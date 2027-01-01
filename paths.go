package waysplice

import (
	"context"
	"slices"
	"time"
)

// Node.mu protects the registered paths and the hysteresis choice for each peer.
type peerPaths struct {
	sessions           []*session
	active             *session
	probeRound         uint64
	load               pathLoad
	lastSwitch         time.Time
	switchReason       string
	cancelRecovery     context.CancelFunc
	cancelAlternate    context.CancelFunc
	lastAlternateProbe time.Time

	lastPathChange      time.Time
	directProbeRevision uint64
	directRetryAfter    time.Time
	nextEndpoint        int

	replacement    relayReplacement
	lastRelayTrial time.Time
	lastTrialHop   PeerID

	split       *pathSplit
	capacity    capacityDemand
	splitReason string
}

const (
	switchQuality  = "quality"
	switchRollback = "load rollback"
)

func (paths *peerPaths) selectPath(next *session, now time.Time, reason string) {
	if next == paths.active {
		return
	}
	if paths.active != nil && next != nil {
		if paths.active.failures > 0 && next.healthy() {
			reason = "failover"
		}
		paths.lastSwitch, paths.switchReason = now, reason
	}
	paths.stopSplit(reason)
	paths.active = next
	paths.resetComparisons()
	paths.capacity = capacityDemand{}
	if reason == switchQuality || reason == switchRollback {
		// Retained costs must expire with the load that produced them, even
		// when demand briefly dropped just before switching.
		paths.load = pathLoad{rate: paths.load.rate}
	} else {
		paths.resetLoad()
	}
}

func (s *session) recoveringLocked() bool {
	return s.streamCheck.repairing || s.failures > 0 && s.n.peers[s.peer].cancelRecovery != nil
}

func (paths *peerPaths) canReplaceDirect(s *session, mode PathMode) bool {
	if !s.healthy() {
		return true
	}
	// PreferDirect ranks every direct path equally. Only a specific entry
	// or a peer's request on this connection protects a healthy standby.
	return s != paths.active && (mode == PreferDirect || s.preference(mode) == "")
}

// Match only sessions of the same transport and direction. An admitted
// connection may reuse a live path or replace one when its family is full.
func (paths *peerPaths) matchSessionLocked(s *session) (reuse, replace *session, err error) {
	var standby *session
	sameFamily := 0
	remote, static := s.contactEndpoint(), s.usesStaticEntry()
	mode := s.pathModeLocked()
	for _, old := range paths.sessions {
		if old.kind != s.kind || old.outgoing != s.outgoing || !slices.Equal(old.path, s.path) || old.closed.Load() || !s.n.sessionAllowedLocked(old) {
			continue
		}
		if s.kind == "relay" {
			if old == paths.active && s.lease.trial {
				continue
			}
			return old, nil, nil
		}
		if s.outgoing && old.matchesContact(remote, s.webSocket, static) {
			if old.recoveringLocked() {
				return nil, old, nil
			}
			return old, nil, nil
		}
		previous := old.contactEndpoint()
		if previous.Addr().BitLen() != remote.Addr().BitLen() {
			continue
		}
		// Distinct source ports on one listener can represent different NAT paths.
		if !s.outgoing && previous == remote && old.localEndpoint == s.localEndpoint {
			return nil, old, nil
		}
		sameFamily++
		if !paths.canReplaceDirect(old, mode) {
			continue
		}
		if standby == nil || standby.healthy() && !old.healthy() {
			standby = old
		}
	}
	if sameFamily < maxDirectPerFamily {
		return nil, nil, nil
	}
	if standby == nil {
		return nil, nil, ErrQueueFull
	}
	return nil, standby, nil
}

// Publish the new session before removing the old one so the peer keeps its
// selection history and instance binding while a full family rotates.
func (n *Node) addSessionLocked(paths *peerPaths, s, replaced *session) (failover bool) {
	previous := paths.active
	if s.kind == "udp" {
		n.natSequence++
		s.udpSessionID = n.natSequence
	}
	paths.sessions = append(paths.sessions, s)
	n.sessionCount++
	if replaced != nil {
		n.removeSessionLocked(replaced)
	}
	n.ensureActiveLocked(paths, s.registeredAt, "new path")
	failover = previous != nil && !previous.healthy() && paths.active == s
	if paths.cancelRecovery != nil && paths.active != nil && paths.active.failures == 0 {
		paths.cancelRecovery()
	}
	if s.lease != nil && previous != nil && previous.lease != nil {
		// Different routes in an explicit topology are independent backups.
		sameRoute := slices.Equal(previous.path, s.path)
		recovered := s.outgoing && failover && s.sharesBinding(previous) && (n.policy.Load().automatic || sameRoute)
		if s.lease.trial || recovered {
			paths.replacement = relayReplacement{old: previous, next: s}
		}
		if s.lease.trial && sameRoute {
			// A refused or interrupted trial must not consume the first-leg change.
			l := previous.lease
			l.lastReview, l.baseline, l.slowRounds = s.registeredAt, previous.rtt, 0
		}
	}
	return failover
}

func (n *Node) removeSessionLocked(s *session) {
	paths := n.peers[s.peer]
	if paths == nil {
		return
	}
	if i := slices.Index(paths.sessions, s); i >= 0 {
		paths.sessions = slices.Delete(paths.sessions, i, i+1)
		n.sessionCount--
		if s.lease == nil && s.closed.Load() {
			paths.endpointsChanged(time.Now())
		}
		if s.udpSessionID != 0 {
			for _, ipv6 := range []bool{false, true} {
				key := observer{s.peer, ipv6}
				if mapping := n.observations[key]; mapping.sessionID == s.udpSessionID {
					mapping.sessionID = 0
					n.observations[key] = mapping
				}
			}
		}
	}
	if paths.isSecondary(s) {
		paths.stopSplit("path removed")
	}
	if paths.load.previous == s {
		paths.load.previous = nil
	}
	if paths.active == s {
		now := time.Now()
		paths.selectPath(n.bestAvailableLocked(paths, false, nil, now), now, "path removed")
	}
	if pair := paths.replacement; pair.old == s || pair.next == s {
		// A replacement for a permanent route becomes a normal backup.
		if pair.old == s && !s.lease.trial {
			pair.next.lease.trial = false
		}
		paths.replacement = relayReplacement{}
	}
	if len(paths.sessions) == 0 {
		delete(n.peers, s.peer)
		if c, ok := n.conflicts[s.peer]; ok && c.confirmedAt.IsZero() {
			delete(n.conflicts, s.peer)
		}
	}
}

// Reclaim only on admission pressure. A circuit can still be carrying traffic
// while both of its direct legs look idle to the local IP port.
func (n *Node) idleSessionLocked(now time.Time) *session {
	p := n.policy.Load()
	protected := make(map[PeerID]bool)
	for _, id := range p.members[n.id].Links {
		protected[id] = true
	}
	for _, id := range n.o.Auth.TrustedEntrypoints {
		protected[id] = true
	}
	for lease := range n.circuits {
		for _, leg := range lease.legs {
			protected[leg.peer] = true
		}
	}
	before := now.Add(-pathIdleAfter)
	var oldest *session
	for id, paths := range n.peers {
		if protected[id] || p.members[id].Transit || n.attempts[id] != nil || len(paths.sessions) == 1 && paths.sessions[0].isKeepalivePeer() {
			continue
		}
		for _, candidate := range paths.sessions {
			last := candidate.ipIdleSince()
			if candidate.lease != nil || candidate.closed.Load() || !last.Before(before) {
				continue
			}
			if candidate.usesStaticEntry() {
				continue
			}
			before, oldest = last, candidate
		}
	}
	return oldest
}

// Only paths with the same grants and remote instance share firewall return traffic.
func (s *session) sharesBinding(other *session) bool {
	return s.firewallPeer.Binding == other.firewallPeer.Binding
}

func (s *session) healthy() bool {
	return s != nil && s.failures == 0 && !s.ipDegraded()
}

func (n *Node) preferredSession(peer PeerID, directOnly bool) *session {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.preferredSessionLocked(n.peers[peer], directOnly, nil)
}

func (n *Node) preferredSessionLocked(paths *peerPaths, directOnly bool, packet *innerPacket) *session {
	if paths == nil {
		return nil
	}
	// Only probe rounds commit quality changes. A per-packet grant or an
	// unavailable path can still require an immediate alternative.
	if s := paths.active; s != nil && (!directOnly || s.lease == nil) && !s.closed.Load() &&
		s.failures == 0 && n.sessionAllowedLocked(s) &&
		(packet == nil || packet.authorizedOn(n, s.localIdentity, s.remoteIdentity)) {
		return s
	}
	return n.bestAvailableLocked(paths, directOnly, packet, time.Now())
}

func (s *session) controlBackup() *session {
	s.n.mu.Lock()
	defer s.n.mu.Unlock()
	return s.controlBackupLocked(time.Now())
}

// Control traffic can bypass a suspect path without moving IP traffic.
func (s *session) controlBackupLocked(now time.Time) *session {
	const (
		fallback = 1 << iota
		sameTransport
	)
	paths := s.n.peers[s.peer]
	if paths == nil {
		return nil
	}
	var best *session
	var bestRank int
	for _, b := range paths.sessions {
		// Only an end-to-end rendezvous can start on a relay. Direct
		// neighbor queries and circuit legs must stay on direct sessions.
		if b == s || s.lease == nil && b.lease != nil || !b.healthy() || b.closed.Load() || !b.sharesBinding(s) ||
			now.Before(b.streamCheck.avoidUntil) || !s.n.sessionAllowedLocked(b) {
			continue
		}
		rank := 0
		if b.kind == s.kind {
			rank |= sameTransport
		}
		if b.preference(b.pathModeLocked()) == "" {
			rank |= fallback
		}
		if best == nil || rank < bestRank || rank == bestRank && b.smoothedCost() < best.smoothedCost() {
			best, bestRank = b, rank
		}
	}
	return best
}

func (n *Node) controlSessionLocked(peer PeerID, directOnly bool) *session {
	s := n.preferredSessionLocked(n.peers[peer], directOnly, nil)
	if now := time.Now(); s != nil && now.Before(s.streamCheck.avoidUntil) {
		if b := s.controlBackupLocked(now); b != nil {
			return b
		}
	}
	return s
}

func (n *Node) ensureActiveLocked(paths *peerPaths, now time.Time, reason string) {
	active := paths.active
	if active.healthy() && !active.closed.Load() && n.sessionAllowedLocked(active) {
		return
	}
	next := n.bestAvailableLocked(paths, false, nil, now)
	if active != nil && active.ipDegraded() && active.failures == 0 && !active.closed.Load() && n.sessionAllowedLocked(active) {
		if !next.healthy() || !next.sharesBinding(active) {
			return
		}
		reason = active.traffic.degradation
	}
	paths.selectPath(next, now, reason)
}

// Only an unavailable path or a packet-specific grant bypasses quality hysteresis.
func (n *Node) bestAvailableLocked(paths *peerPaths, directOnly bool, packet *innerPacket, now time.Time) *session {
	const (
		fallback = 1 << iota
		unmeasured
		differentGrant
		unhealthy
	)
	var best *session
	var bestRank int
	for _, s := range paths.sessions {
		if s.closed.Load() || directOnly && s.lease != nil || !n.sessionAllowedLocked(s) ||
			packet != nil && !packet.authorizedOn(n, s.localIdentity, s.remoteIdentity) {
			continue
		}
		rank := 0
		if !s.healthy() {
			rank |= unhealthy
		}
		if active := paths.active; active != nil && !s.sharesBinding(active) && packet == nil && !directOnly {
			rank |= differentGrant
		}
		if !s.measuredRecently(now) {
			rank |= unmeasured
		}
		if s.preference(s.pathModeLocked()) == "" {
			rank |= fallback
		}
		if best == nil || rank < bestRank || rank == bestRank && (s.failures < best.failures ||
			s.failures == best.failures && s.smoothedCost() < best.smoothedCost()) {
			best, bestRank = s, rank
		}
	}
	return best
}
