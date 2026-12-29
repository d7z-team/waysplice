package waysplice

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"
)

// Node.mu protects the registered paths and the hysteresis choice for each peer.
type peerPaths struct {
	sessions           []*session
	active             *session
	comparison         pathComparison
	lastQualitySwitch  time.Time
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

	split                        *pathSplit
	lastSecondary                *session
	demandUntil, splitRetryAfter time.Time
}

func (paths *peerPaths) selectPath(next *session, now time.Time, reason string) {
	if next == paths.active {
		return
	}
	if paths.active != nil && next != nil {
		if !paths.active.healthy() && next.healthy() {
			reason = "failover"
		}
		paths.lastSwitch, paths.switchReason = now, reason
	}
	paths.active = next
	paths.split = nil
	paths.lastSecondary = nil
	paths.splitRetryAfter = time.Time{}
	paths.comparison = pathComparison{}
}

// Match only sessions of the same transport and direction. An admitted
// connection may reuse a live path or replace one when its family is full.
func (paths *peerPaths) matchSessionLocked(s *session) (reuse, replace *session) {
	var standby *session
	sameFamily := 0
	remote := s.contactEndpoint()
	for _, old := range paths.sessions {
		if old.kind != s.kind || old.outgoing != s.outgoing || !slices.Equal(old.path, s.path) || old.closed.Load() || !s.n.sessionAllowedLocked(old) {
			continue
		}
		if s.kind == "relay" {
			if old == paths.active && s.lease.trial {
				continue
			}
			return old, nil
		}
		previous := old.contactEndpoint()
		if s.outgoing && previous == remote {
			if old.failures > 0 && paths.cancelRecovery != nil {
				return nil, old
			}
			return old, nil
		}
		if previous.Addr().BitLen() != remote.Addr().BitLen() {
			continue
		}
		// Distinct source ports on one listener can represent different NAT paths.
		if !s.outgoing && previous == remote && old.localEndpoint == s.localEndpoint {
			return nil, old
		}
		sameFamily++
		if standby == nil || standby == paths.active {
			standby = old
		}
	}
	if sameFamily >= maxDirectPerFamily {
		return nil, standby
	}
	return nil, nil
}

// Publish the new session before removing the old one so the peer keeps its
// selection history and instance binding while a full family rotates.
func (n *Node) addSessionLocked(paths *peerPaths, s, replaced *session) (failover bool) {
	previous := paths.active
	paths.sessions = append(paths.sessions, s)
	n.sessionCount++
	if replaced != nil {
		n.removeSessionLocked(replaced)
	}
	pair := n.pathCandidatesLocked(paths, false, nil)
	paths.selectPath(pair.preferred(paths.active), s.registeredAt, "new path")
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
		if s.q != nil {
			for _, ipv6 := range []bool{false, true} {
				key := observer{s.peer, ipv6}
				if old, ok := n.observations[key]; ok && old.registered.Equal(s.registeredAt) {
					old.registered = time.Time{}
					n.observations[key] = old
				}
			}
		}
	}
	if paths.isSecondary(s) {
		paths.split = nil
	}
	if paths.lastSecondary == s {
		paths.lastSecondary = nil
		paths.splitRetryAfter = time.Time{}
	}
	if paths.active == s {
		paths.selectPath(n.pathCandidatesLocked(paths, false, nil).preferred(nil), time.Now(), "path removed")
	}
	if pair := paths.replacement; pair.old == s || pair.next == s {
		// A replacement for a permanent route becomes a normal backup.
		if pair.old == s && !s.lease.trial {
			pair.next.lease.trial = false
		}
		paths.replacement = relayReplacement{}
	}
	if paths.comparison.candidate == s {
		paths.comparison = pathComparison{}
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
		if protected[id] || p.members[id].Transit || n.attempts[id] != nil {
			continue
		}
		for _, candidate := range paths.sessions {
			last := candidate.ipIdleSince()
			if candidate.lease != nil || candidate.closed.Load() || !last.Before(before) {
				continue
			}
			if candidate.outgoing && slices.Contains(n.o.Auth.TrustedEndpoints, Endpoint{candidate.kind, candidate.contactEndpoint()}) {
				continue
			}
			before, oldest = last, candidate
		}
	}
	return oldest
}

func (s *session) healthCost() time.Duration {
	return s.rtt + 2*s.jitter + time.Duration(float64(500*time.Millisecond)*s.loss)
}

// The TCP penalty ranks direct paths only. Relay comparisons use healthCost.
func (s *session) transportPenalty() time.Duration {
	if s.kind == "tcp" {
		return 25 * time.Millisecond
	}
	return 0
}

func (s *session) pathCost() time.Duration {
	return s.healthCost() + s.transportPenalty()
}

// Only paths with the same grants and remote instance share firewall return traffic.
func (s *session) sharesBinding(other *session) bool {
	return s.firewallPeer.Binding == other.firewallPeer.Binding
}

func (s *session) healthy() bool {
	return s != nil && s.failures == 0 && !s.ipDegraded()
}

func (s *session) outranks(other, active, candidate *session) bool {
	if other == nil {
		return true
	}
	if s.failures != other.failures {
		return s.failures < other.failures
	}
	if active != nil && active.failures == 0 {
		if same := s.sharesBinding(active); same != other.sharesBinding(active) {
			return same
		}
	}
	if s.ipDegraded() != other.ipDegraded() {
		return !s.ipDegraded()
	}
	if (s.rtt == 0) != (other.rtt == 0) {
		return s.rtt != 0
	}
	// Nearly equal alternatives must not keep restarting a probe comparison.
	if s == candidate {
		return !other.improvesOn(s)
	}
	if other == candidate {
		return s.improvesOn(other)
	}
	return s.pathCost() < other.pathCost()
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
	return n.pathCandidatesLocked(paths, directOnly, packet).preferred(nil)
}

type pathPair struct {
	direct, relay *session
	preferDirect  bool
}

// New paths, probe failures and policy changes take effect without waiting
// for quality samples. An IP write failure does not invalidate control traffic.
func (pair pathPair) preferred(active *session) *session {
	direct, relay := pair.direct, pair.relay
	if active == nil || active.failures > 0 {
		switch {
		case direct == nil:
			return relay
		case relay == nil:
			return direct
		case relay.failures < direct.failures || relay.healthy() && !direct.healthy():
			return relay
		default:
			return direct
		}
	}
	if active.ipDegraded() {
		for _, s := range []*session{direct, relay} {
			if s.healthy() && s.sharesBinding(active) {
				return s
			}
		}
	}
	if pair.preferDirect && active.kind == "relay" && direct.healthy() && direct.sharesBinding(active) {
		return direct
	}
	return active
}

func (n *Node) pathCandidatesLocked(paths *peerPaths, directOnly bool, packet *innerPacket) pathPair {
	var pair pathPair
	active, candidate := paths.active, paths.comparison.candidate
	if directOnly {
		active, candidate = nil, nil
	} else if !active.healthy() || packet != nil {
		candidate = nil
	}
	for _, s := range paths.sessions {
		// Circuit authorization itself performs direct-only lookups.
		if s.closed.Load() || directOnly && len(s.path) > 0 || !n.sessionAllowedLocked(s) {
			continue
		}
		if packet != nil && !packet.authorizedOn(n, s.localIdentity, s.remoteIdentity) {
			continue
		}
		best := &pair.direct
		if s.kind == "relay" {
			best = &pair.relay
		}
		if s.outranks(*best, active, candidate) {
			*best = s
		}
	}
	if pair.direct != nil && pair.relay != nil {
		_, mode := n.peerPathModesLocked(pair.direct.peer, pair.direct.remoteIdentity.Addresses)
		pair.preferDirect = mode == PreferDirect
	}
	return pair
}

const (
	pathHoldDown       = 30 * time.Second
	pathDecisionRounds = 3
)

type pathComparison struct {
	candidate                                  *session
	currentRTT, candidateRTT                   time.Duration
	switchRounds, recoveryRounds, stableRounds int
}

func pathMargin(cost time.Duration) time.Duration {
	return max(5*time.Millisecond, cost/5)
}

func significantGain(current, candidate time.Duration) bool {
	return current-candidate >= pathMargin(current)
}

func (s *session) improvesOn(current *session) bool {
	return significantGain(current.pathCost(), s.pathCost())
}

// Prefer a clear improvement within the active transport family before
// comparing direct and relayed paths. TCP's bias applies only to direct legs.
func (pair pathPair) challenger(active *session) *session {
	same, other := pair.direct, pair.relay
	if active.kind == "relay" {
		same, other = other, same
	}
	if same != nil && same != active && same.improvesOn(active) {
		return same
	}
	if pair.preferDirect {
		return nil
	}
	return other
}

// Pair only fresh probes of the same two paths. Extra samples from one side
// replace its pending sample rather than counting a previous reply twice.
func (paths *peerPaths) recordProbe(pair pathPair, measured *session, rtt time.Duration, now time.Time) {
	paths.selectPath(pair.preferred(paths.active), now, "quality")
	active := paths.active
	c := &paths.comparison
	if active == nil || active.failures != 0 {
		*c = pathComparison{}
		return
	}
	next := pair.challenger(active)
	// An unloaded backup can have a lower RTT precisely because it could
	// not carry its share. Keep failure handling independent of the trial.
	comparingLoad := paths.isSecondary(next) ||
		next == paths.lastSecondary && now.Before(paths.splitRetryAfter) && now.Before(paths.demandUntil)
	if !next.healthy() || !next.sharesBinding(active) || comparingLoad {
		*c = pathComparison{}
		return
	}
	if c.candidate != next {
		*c = pathComparison{candidate: next}
	}
	switch measured {
	case active:
		c.currentRTT = rtt
	case next:
		c.candidateRTT = rtt
	}
	if c.currentRTT == 0 || c.candidateRTT == 0 {
		return
	}

	// A spike can affect smoothed costs for several rounds. Require both the
	// latest sample and the smoothed cost to support a quality switch.
	current, candidate := c.currentRTT, c.candidateRTT
	c.currentRTT, c.candidateRTT = 0, 0
	cost, nextCost := active.healthCost(), next.healthCost()
	returnDirect := active.kind == "relay" && next.kind != "relay"
	returnUDP := active.kind == "tcp" && next.kind == "udp"
	// Only a sustained gain before transport penalties can end a hold-down early.
	if (returnDirect || returnUDP) && significantGain(current, candidate) && significantGain(cost, nextCost) {
		c.recoveryRounds++
	} else {
		c.recoveryRounds = 0
	}
	if active.kind != "relay" && next.kind != "relay" {
		a, b := active.transportPenalty(), next.transportPenalty()
		current, candidate = current+a, candidate+b
		cost, nextCost = cost+a, nextCost+b
	}
	clearGain := significantGain(current, candidate) && significantGain(cost, nextCost)
	// A nearly equal direct path can take over once the hold-down expires.
	nearTie := returnDirect && candidate-current <= pathMargin(candidate)/2 && nextCost-cost <= pathMargin(nextCost)/2
	if !clearGain && !nearTie {
		c.switchRounds = 0
		c.stableRounds++
		return
	}
	c.stableRounds = 0
	c.switchRounds++
	holding := now.Sub(paths.lastQualitySwitch) < pathHoldDown
	if c.switchRounds < pathDecisionRounds || holding && c.recoveryRounds < pathDecisionRounds {
		return
	}
	paths.selectPath(next, now, "quality")
	paths.lastQualitySwitch = now
}

// Return the first neighbor to reconsider when a dial slot becomes available.
func (n *Node) dialNeighborsLocked(next int) int {
	p := n.policy.Load()
	if n.state != running || !n.ready(p) {
		return next
	}
	targets := p.members[n.id].Links
	for range targets {
		next %= len(targets)
		peer := targets[next]
		if n.attempts[peer] == nil && n.peerPathModeLocked(peer) != Blocked && n.preferredSessionLocked(n.peers[peer], false, nil) == nil {
			select {
			case n.neighborDialSlots <- struct{}{}:
				n.startDialLocked(peer, n.neighborDialSlots)
			default:
				return next
			}
		}
		next++
	}
	return next
}

func (n *Node) maintain() {
	maintenance := time.NewTicker(n.o.MaintenanceInterval)
	defer maintenance.Stop()
	probes := time.NewTicker(n.o.Probe.scanInterval())
	defer probes.Stop()

	nextNeighbor := 0
	upkeep := func() {
		n.prunePaths()
		n.mu.Lock()
		if n.port != nil {
			n.port.tracker.Expire(time.Now())
		}
		nextNeighbor = n.dialNeighborsLocked(nextNeighbor)
		n.mu.Unlock()
	}
	upkeep()
	for {
		select {
		case <-n.ctx.Done():
			return
		case <-maintenance.C:
			upkeep()
		case <-probes.C:
			n.scanProbes()
		}
	}
}

const (
	// DefaultMTU is the preferred link MTU for a mesh adapter.
	DefaultMTU = 1300
	// MinMTU is the smallest MTU for a dual-stack adapter.
	MinMTU = 1280
)

// LinkMTU resolves a dual-stack adapter's MTU against this node's receive limit.
func (n *Node) LinkMTU(mtu uint32) (uint32, error) {
	if n == nil {
		return 0, errors.New("node is required")
	}
	if mtu == 0 {
		mtu = min(DefaultMTU, uint32(n.MaxIPSize()))
	}
	if mtu < MinMTU || mtu > uint32(n.MaxIPSize()) {
		return 0, fmt.Errorf("MTU must be between %d and %d", MinMTU, n.MaxIPSize())
	}
	return mtu, nil
}

// RecommendedMTU returns an MTU in bytes for the given inner address family.
// A nonpositive limit selects MaxIPSize. The preferred path also caps the
// result at its remote receive limit and QUIC budget, subject to the IPv6
// minimum. Without a path only local limits apply. An IPv6 limit below 1280 yields zero.
func (n *Node) RecommendedMTU(peer PeerID, ipv6 bool, limit int) int {
	if limit <= 0 || limit > n.o.MaxIPSize {
		limit = n.o.MaxIPSize
	}
	if ipv6 && limit < MinMTU {
		return 0
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if s := n.preferredSessionLocked(n.peers[peer], false, nil); s != nil {
		limit = min(limit, s.remoteIPLimit)
		if b := int(s.budget.Load()); b > 0 {
			if ipv6 {
				b = max(MinMTU, b)
			}
			limit = min(limit, b)
		}
	}
	return limit
}
