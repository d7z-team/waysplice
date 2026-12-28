package waysplice

import (
	"cmp"
	"time"
)

const (
	relayTrialInterval  = time.Minute
	relayIdleTimeout    = 10 * time.Minute
	relayReviewInterval = 10 * time.Minute
)

type relayPlan struct {
	path   []PeerID
	via    PeerID // Limit an automatic route lookup to this neighbor.
	backup bool
}

// Recheck trial eligibility when reserving the circuit. A signed lookup
// can outlive a policy change or a failover.
func (n *Node) canTrialRelayLocked(paths *peerPaths, now time.Time) bool {
	return paths != nil && paths.cancelRecovery == nil && paths.active.healthy() &&
		n.sessionCount < n.o.MaxSessions &&
		paths.hasRecentIPTraffic(now) && n.usableLocked(paths.active)
}

// Only the accepting endpoint can build a second stream over the same
// sequence of hops. Intermediate leg changes are invisible to the endpoints.
func (n *Node) reviewRelayLocked(s *session, now time.Time) bool {
	l := s.lease
	first := l.legs[0]
	neighbor := n.peers[first.peer]
	next := n.preferredSessionLocked(neighbor, true, nil)
	changed := next.healthy() && next != first && next.rtt > 0 && (!first.healthy() || next.improvesOn(first)) &&
		(neighbor.lastSwitch.After(l.lastReview) || next.registeredAt.After(l.lastReview))
	age := now.Sub(cmp.Or(l.lastReview, s.registeredAt))
	// Stagger reviews without adding a timer or work for low-latency paths.
	due := s.rtt > pathMargin(s.rtt) && age >= relayReviewInterval+time.Duration(n.id[0]^s.peer[0])*time.Second/4
	if !changed && l.slowRounds < pathDecisionRounds && !due {
		return false
	}
	l.lastReview, l.baseline, l.slowRounds = now, s.rtt, 0
	return true
}

// Keep outage recovery independent of the rate limit on speculative circuits.
func (n *Node) alternateRelayLocked(target PeerID, now time.Time) relayPlan {
	paths := n.peers[target]
	mode := n.peerPathModeLocked(target)
	if paths == nil || paths.cancelRecovery != nil || !mode.allowsRelay() {
		return relayPlan{}
	}
	active := paths.active
	automatic := n.policy.Load().automatic
	var relays int
	for _, s := range paths.sessions {
		if s.lease != nil && !s.closed.Load() && n.sessionAllowedLocked(s) {
			relays++
		}
	}
	direct := n.preferredSessionLocked(paths, true, nil)
	needRelay := direct == nil || direct.failures > 0
	fallback := relayPlan{backup: needRelay && (relays == 0 || !automatic && relays == 1)}
	if now.Sub(paths.lastRelayTrial) < relayTrialInterval || len(n.circuits) >= n.o.MaxCircuits ||
		!n.canTrialRelayLocked(paths, now) || active.rtt == 0 {
		return fallback
	}
	if active.lease != nil {
		if active.outgoing || automatic && relays != 1 || paths.replacement.next != nil {
			return fallback
		}
		if n.reviewRelayLocked(active, now) {
			paths.lastTrialHop = PeerID{}
			paths.lastRelayTrial = now
			return relayPlan{path: active.path}
		}
		if !automatic {
			return fallback
		}
	} else if mode != Auto || relays != 0 || comparePeer(n.id, target) >= 0 {
		return fallback
	}

	margin := pathMargin(active.rtt)
	if active.rtt <= margin {
		return fallback
	}
	next := n.nextTrialHopLocked(paths, margin)
	if next == nil {
		if active.lease == nil {
			paths.lastRelayTrial = now
		}
		return fallback
	}
	paths.lastRelayTrial = now
	paths.lastTrialHop = next.peer
	if active.lease != nil {
		return relayPlan{via: next.peer}
	}
	return relayPlan{path: []PeerID{n.id, next.peer, target}}
}

// Rotate first hops in RTT order, wrapping to the fastest.
func (n *Node) nextTrialHopLocked(paths *peerPaths, margin time.Duration) *session {
	active := paths.active
	automatic := n.policy.Load().automatic
	previous := n.preferredSessionLocked(n.peers[paths.lastTrialHop], true, nil)
	compare := func(a, b *session) int {
		return cmp.Or(cmp.Compare(a.rtt, b.rtt), comparePeer(a.peer, b.peer))
	}
	var fastest, next *session
	for via, neighbor := range n.peers {
		if via == active.peer || active.lease != nil && via == active.path[1] {
			continue
		}
		first := n.preferredSessionLocked(neighbor, true, nil)
		if !first.healthy() || first.rtt == 0 || active.rtt-first.rtt < margin {
			continue
		}
		// Avoid repeating a signed route lookup through an unchanged neighbor.
		if active.lease != nil && first == previous && !first.registeredAt.After(paths.lastRelayTrial) &&
			!neighbor.lastSwitch.After(paths.lastRelayTrial) {
			continue
		}
		if !automatic && !n.circuitAllowedLocked([]PeerID{n.id, via, active.peer}) {
			continue
		}
		if fastest == nil || compare(first, fastest) < 0 {
			fastest = first
		}
		if previous != nil && compare(first, previous) > 0 && (next == nil || compare(first, next) < 0) {
			next = first
		}
	}
	return cmp.Or(next, fastest)
}

type relayReplacement struct {
	old, next *session
}

func (n *Node) retireRelayLocked(paths *peerPaths, s *session, now time.Time) bool {
	if s.lease == nil {
		return false
	}
	idle := now.Sub(s.ipIdleSince())
	interval := n.o.Probe.Interval
	keep := paths.active
	pair := paths.replacement
	replacing := pair.next != nil && (s == pair.old || s == pair.next)
	if replacing || !s.lease.trial {
		// Explicit backups remain available. Automatic circuits need a
		// recent successful probe on the surviving path before retirement.
		if !replacing && (!n.policy.Load().automatic || !s.outgoing || idle < relayIdleTimeout) {
			return false
		}
		if keep == s || !keep.healthy() || now.Sub(keep.lastProbeSuccess)/2 > max(interval, idleProbeInterval) || !n.usableLocked(keep) {
			return false
		}
		if !replacing {
			return keep.sharesBinding(s)
		}
		if keep.lastProbeSuccess.Before(pair.next.registeredAt) {
			return false
		}
		quiet := min(idle, now.Sub(pair.next.registeredAt))
		if !pair.next.lease.trial {
			return quiet >= interval && keep.sharesBinding(s)
		}
		if quiet/5 < interval {
			return false
		}
		if s == pair.old {
			return keep.sharesBinding(s) && now.Sub(paths.lastSwitch) >= interval
		}
		return idle >= pathHoldDown && paths.comparison.switchRounds == 0 &&
			(s.lastIPTraffic.IsZero() || keep.sharesBinding(s))
	}

	used := keep == s || !s.lastIPTraffic.IsZero()
	if idle/5 < interval || used && idle < relayIdleTimeout {
		return false
	}
	direct := n.preferredSessionLocked(paths, true, nil)
	if !direct.healthy() || now.Sub(direct.lastProbeSuccess)/2 > max(interval, idleProbeInterval) {
		return false
	}
	if used {
		if !s.sharesBinding(direct) {
			return false
		}
		// After idle retirement the next burst can try the fastest hop again.
		paths.lastRelayTrial = time.Time{}
		paths.lastTrialHop = PeerID{}
		return true
	}
	if idle < pathHoldDown {
		c := &paths.comparison
		if c.candidate != s || c.stableRounds < pathDecisionRounds {
			return false
		}
	}
	paths.lastRelayTrial = now
	return true
}
