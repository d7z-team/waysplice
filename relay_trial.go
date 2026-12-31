package waysplice

import (
	"cmp"
	"slices"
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

func (n *Node) canTrialRelayLocked(paths *peerPaths) bool {
	return paths != nil && paths.cancelRecovery == nil && paths.active.healthy() &&
		paths.replacement.next == nil && n.sessionCount < n.o.MaxSessions && n.usableLocked(paths.active)
}

func shareRelay(a, b []PeerID) bool {
	for _, hop := range a[1 : len(a)-1] {
		if slices.Contains(b, hop) {
			return true
		}
	}
	return false
}

// Both endpoints reserve capacity before the inner handshake and recheck
// the authenticated binding at registration.
func (l *circuitLease) reserveTrialLocked() bool {
	n := l.n
	outgoing := l.inbound == (PeerID{})
	target := l.path[0]
	if outgoing {
		target = l.path[len(l.path)-1]
	}
	paths := n.peers[target]
	if !n.canTrialRelayLocked(paths) {
		return false
	}
	active := paths.active
	if outgoing {
		now := time.Now()
		mode := active.pathModeLocked()
		if !paths.hasRecentIPTraffic(now) || active.lease == nil && (active.preference(mode) != "" || !mode.allowsRelay()) {
			return false
		}
		if active.lease != nil {
			switch {
			case slices.Equal(active.path, l.path):
				if active.outgoing && n.betterFirstLegLocked(active) == nil {
					return false
				}
			case paths.wantsCapacity(now):
				if shareRelay(active.path, l.path) {
					return false
				}
			case active.outgoing && !active.poorQuality():
				return false
			}
		}
	}
	for other := range n.circuits {
		if other == active.lease || other.transit || other.path[0] != target && other.path[len(other.path)-1] != target {
			continue
		}
		// In crossed trials the original dialer controls the improved first leg.
		if !outgoing && !active.outgoing && active.lease != nil && slices.Equal(l.path, active.lease.path) &&
			other.trialOf == active && other.inbound == (PeerID{}) {
			continue
		}
		// A distinct explicit route is a permanent backup.
		if active.lease == nil || n.policy.Load().automatic || other.trial || slices.Equal(other.path, l.path) {
			return false
		}
	}
	l.trialOf = active
	return true
}

// A backup for a direct path may use a rotated grant. A relay replacement
// must preserve the original circuit's return-traffic binding.
func (l *circuitLease) acceptTrialLocked(s *session) bool {
	paths := l.n.peers[s.peer]
	base := l.trialOf
	l.trialOf = nil
	return l.n.canTrialRelayLocked(paths) && paths.active == base && s.instance == base.instance &&
		(base.lease == nil || s.sharesBinding(base))
}

func (n *Node) betterFirstLegLocked(s *session) *session {
	first := s.lease.legs[0]
	next := n.preferredSessionLocked(n.peers[first.peer], true, nil)
	if next.healthy() && next != first && next.rtt > 0 && (!first.healthy() || significantGain(first.smoothedCost(), next.smoothedCost())) {
		return next
	}
	return nil
}

func (s *session) poorQuality() bool {
	return s.poorRounds >= pathDecisionRounds || s.lease != nil && s.lease.slowRounds >= pathDecisionRounds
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
	needRelay := !direct.healthy()
	fallback := relayPlan{backup: needRelay && (relays == 0 || relays == 1 && (!automatic || !active.healthy()))}
	if now.Sub(paths.lastRelayTrial) < relayTrialInterval || len(n.circuits) >= n.o.MaxCircuits ||
		!n.canTrialRelayLocked(paths) || !paths.hasRecentIPTraffic(now) || active.rtt == 0 {
		return fallback
	}
	capacity := paths.wantsCapacity(now) && paths.capacity.failedRate == 0 &&
		(!paths.capacity.singleTCP || active.lease != nil)
	poor := active.poorQuality()
	review := false
	if lease := active.lease; lease != nil {
		if automatic && relays != 1 {
			return fallback
		}
		// Either endpoint may improve the first leg. Only the accepting
		// endpoint periodically reviews the opaque intermediate legs.
		next := n.betterFirstLegLocked(active)
		changed := next != nil && (n.peers[next.peer].lastSwitch.After(lease.lastReview) || next.registeredAt.After(lease.lastReview))
		if !active.outgoing {
			age := now.Sub(cmp.Or(lease.lastReview, active.registeredAt))
			due := relayReviewInterval + time.Duration(n.id[0]^target[0])*time.Second/4
			review = lease.slowRounds >= pathDecisionRounds || active.rtt > pathMargin(active.rtt) && age >= due
		}
		if changed || review && (!poor || !automatic || next != nil) {
			paths.lastTrialHop = PeerID{}
			paths.lastRelayTrial = now
			return relayPlan{path: active.path}
		}
		if !automatic || active.outgoing && !capacity && !poor {
			return fallback
		}
	} else if active.preference(mode) != "" || relays != 0 || !capacity && !poor && comparePeer(n.id, target) >= 0 {
		return fallback
	}

	if cost := active.smoothedCost(); !capacity && cost <= pathMargin(cost) {
		return fallback
	}
	next := n.nextTrialHopLocked(paths, capacity)
	if next == nil {
		if review {
			paths.lastRelayTrial = now
			return relayPlan{path: active.path}
		}
		if active.lease == nil || capacity || poor {
			paths.lastRelayTrial = now
		}
		return fallback
	}
	paths.lastRelayTrial = now
	paths.lastTrialHop = next.peer
	if active.lease != nil || (capacity || poor) && automatic {
		return relayPlan{via: next.peer}
	}
	return relayPlan{path: []PeerID{n.id, next.peer, target}}
}

// Rotate first hops in quality order, wrapping to the fastest.
func (n *Node) nextTrialHopLocked(paths *peerPaths, capacity bool) *session {
	active := paths.active
	automatic := n.policy.Load().automatic
	previous := n.preferredSessionLocked(n.peers[paths.lastTrialHop], true, nil)
	compare := func(a, b *session) int {
		return cmp.Or(cmp.Compare(a.smoothedCost(), b.smoothedCost()), comparePeer(a.peer, b.peer))
	}
	var fastest, next *session
	for via, neighbor := range n.peers {
		if via == active.peer || active.lease != nil && via == active.path[1] || capacity && slices.Contains(active.path, via) {
			continue
		}
		first := n.preferredSessionLocked(neighbor, true, nil)
		if !first.healthy() || first.rtt == 0 || !capacity && !significantGain(active.smoothedCost(), first.smoothedCost()) {
			continue
		}
		// Avoid repeating a signed route lookup through an unchanged neighbor.
		if first == previous && active.lease != nil && !capacity && !active.poorQuality() &&
			!first.registeredAt.After(paths.lastRelayTrial) && !neighbor.lastSwitch.After(paths.lastRelayTrial) {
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
	if s.lease == nil || paths.split != nil && (s == paths.active || s == paths.split.secondary) ||
		paths.load.previous == s && now.Sub(paths.lastSwitch) < relayTrialInterval {
		return false
	}
	pair := paths.replacement
	replacing := s == pair.old || s == pair.next
	// The replacement dialer owns both circuits during comparison.
	dialer := s
	if replacing {
		dialer = pair.next
	}
	if !dialer.outgoing {
		return false
	}

	idle := now.Sub(s.ipIdleSince())
	interval := n.o.Probe.Interval
	keep := paths.active
	used := keep == s || !s.lastIPTraffic.IsZero()
	// An idle, consistently worse circuit should leave a trial slot for a
	// different first hop when the primary is also deteriorating.
	automatic := n.policy.Load().automatic
	rotate := !replacing && (s.lease.trial || automatic) && idle >= relayTrialInterval &&
		s.comparison.standbyRounds >= pathDecisionRounds && keep != nil && keep != s && keep.sharesBinding(s) && keep.poorQuality()
	if !replacing && !rotate {
		if s.lease.trial {
			if idle/5 < interval || used && idle < relayIdleTimeout {
				return false
			}
			keep = n.preferredSessionLocked(paths, true, nil)
		} else if !automatic || idle < relayIdleTimeout {
			return false
		}
	}
	if keep == s || !keep.healthy() || now.Sub(keep.lastProbeSuccess)/2 > max(interval, idleProbeInterval) || !n.usableLocked(keep) {
		return false
	}
	if rotate {
		return true
	}
	if replacing {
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
		return idle >= pathHoldDown && (s.comparison.standbyRounds >= pathDecisionRounds || idle >= relayTrialInterval) &&
			(s.lastIPTraffic.IsZero() || keep.sharesBinding(s))
	}
	if !s.lease.trial {
		return keep.sharesBinding(s)
	}
	if used {
		if !s.sharesBinding(keep) {
			return false
		}
		// After idle retirement the next burst can try the fastest hop again.
		paths.lastRelayTrial = time.Time{}
		paths.lastTrialHop = PeerID{}
		return true
	}
	if idle < relayTrialInterval && s.comparison.standbyRounds < pathDecisionRounds {
		return false
	}
	paths.lastRelayTrial = now
	return true
}
