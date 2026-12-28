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
	replacement        relayReplacement
	lastAlternateProbe time.Time
	lastPathChange     time.Time
	nextEndpoint       int
	nextRelayTrial     time.Time
	lastTrialHop       PeerID
}

func (paths *peerPaths) selectPath(next *session, now time.Time, reason string) {
	if next == paths.active {
		return
	}
	if paths.active != nil && next != nil {
		if paths.active.failures > 0 && next.failures == 0 {
			reason = "failover"
		}
		paths.lastSwitch, paths.switchReason = now, reason
	}
	paths.active = next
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
		previous := old.contactEndpoint()
		if s.kind == "relay" || s.outgoing && previous == remote {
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
	if previous == nil {
		paths.active = s
	} else {
		paths.selectPath(n.preferredSessionLocked(paths, false, nil), s.registeredAt, "new path")
	}
	failover = previous != nil && previous.failures > 0 && paths.active == s
	if paths.cancelRecovery != nil {
		paths.cancelRecovery()
		// Different routes in an explicit topology are independent backups.
		if failover && s.outgoing && s.lease != nil && previous.lease != nil && s.sharesBinding(previous) &&
			(n.policy.Load().automatic || slices.Equal(previous.path, s.path)) {
			paths.replacement = relayReplacement{old: previous, next: s}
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
			paths.lastPathChange = time.Now()
		}
	}
	if paths.active == s {
		paths.selectPath(n.preferredSessionLocked(paths, false, nil), time.Now(), "path removed")
	}
	if paths.replacement.old == s || paths.replacement.next == s {
		paths.replacement = relayReplacement{}
	}
	if paths.comparison.direct == s || paths.comparison.relay == s {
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
func (s *session) transportCost() time.Duration {
	cost := s.healthCost()
	if s.kind == "tcp" {
		cost += 25 * time.Millisecond
	}
	return cost
}

// Only paths with the same grants and remote instance share firewall return traffic.
func (s *session) sharesBinding(other *session) bool {
	return s.firewallPeer.Binding == other.firewallPeer.Binding
}

func (s *session) outranks(other, active *session) bool {
	if other == nil {
		return true
	}
	if s.failures != other.failures {
		return s.failures < other.failures
	}
	if active != nil && active.failures == 0 {
		if matches := s.sharesBinding(active); matches != other.sharesBinding(active) {
			return matches
		}
	}
	if (s.rtt == 0) != (other.rtt == 0) {
		return s.rtt != 0
	}
	cost, best := s.transportCost(), other.transportCost()
	switch active {
	case s:
		return cost <= best+best/5
	case other:
		return cost+cost/5 < best
	default:
		return cost < best
	}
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
	return n.pathCandidatesLocked(paths, directOnly, packet).preferred(paths.active)
}

type pathPair struct {
	direct, relay *session
	preferDirect  bool
}

func (pair pathPair) preferred(active *session) *session {
	switch {
	case pair.direct == nil:
		return pair.relay
	case pair.relay == nil || pair.direct.failures < pair.relay.failures:
		return pair.direct
	case pair.relay.failures < pair.direct.failures:
		return pair.relay
	case active == nil || active.kind != "relay" || pair.preferDirect && pair.direct.sharesBinding(pair.relay):
		return pair.direct
	default:
		return pair.relay
	}
}

func (n *Node) pathCandidatesLocked(paths *peerPaths, directOnly bool, packet *innerPacket) pathPair {
	var pair pathPair
	active := paths.active
	if directOnly {
		active = nil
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
		if s.outranks(*best, active) {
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
	pathPair
	directRTT, relayRTT                         time.Duration
	switchRounds, slowRelayRounds, stableRounds int
}

func relayMargin(direct time.Duration) time.Duration {
	return max(5*time.Millisecond, direct/5)
}

// Pair only probes completed while the same two paths were candidates.
// Extra samples from one side replace its pending sample.
func (paths *peerPaths) recordProbe(pair pathPair, measured *session, rtt time.Duration, now time.Time) {
	c := &paths.comparison
	direct, relay := pair.direct, pair.relay
	paths.selectPath(pair.preferred(paths.active), now, "quality")
	if direct == nil || relay == nil || direct.failures != 0 || relay.failures != 0 ||
		pair.preferDirect || !direct.sharesBinding(relay) {
		*c = pathComparison{}
		return
	}
	if c.pathPair != pair {
		*c = pathComparison{pathPair: pair}
	}
	switch measured {
	case direct:
		c.directRTT = rtt
	case relay:
		c.relayRTT = rtt
	}
	if c.directRTT == 0 || c.relayRTT == 0 {
		return
	}

	// A single spike can move the smoothed cost for several rounds.
	rttGain, rttMargin := c.directRTT-c.relayRTT, relayMargin(c.directRTT)
	c.directRTT, c.relayRTT = 0, 0
	directCost := direct.healthCost()
	costGain, costMargin := directCost-relay.healthCost(), relayMargin(directCost)
	winner := relay
	switchPath := rttGain >= rttMargin && costGain >= costMargin
	if paths.active == relay {
		winner = direct
		switchPath = rttGain <= rttMargin/2 && costGain <= costMargin/2
	}
	if !switchPath {
		c.switchRounds, c.slowRelayRounds = 0, 0
		c.stableRounds++
		return
	}
	c.stableRounds = 0
	c.switchRounds++
	// Only a consistently slower relay can interrupt the hold-down.
	if winner == direct && rttGain <= -rttMargin && costGain <= -costMargin {
		c.slowRelayRounds++
	} else {
		c.slowRelayRounds = 0
	}
	holding := now.Sub(paths.lastQualitySwitch) < pathHoldDown
	if c.switchRounds < pathDecisionRounds || holding && c.slowRelayRounds < pathDecisionRounds {
		return
	}
	paths.selectPath(winner, now, "quality")
	paths.lastQualitySwitch = now
	*c = pathComparison{}
}

// EndpointDialNeeded reports whether to redial a configured physical contact.
// Pass the last identity authenticated at that address. Existing outgoing paths
// in the same family and transport take precedence when all slots are in use.
func (n *Node) EndpointDialNeeded(peer PeerID, ep Endpoint) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	matched, outgoing := n.directEndpointLocked(peer, ep, true)
	return matched == nil && outgoing < maxDirectPerFamily
}

// directEndpointLocked returns a reusable connection, or the number of usable
// outgoing alternatives in the same transport and address family.
func (n *Node) directEndpointLocked(peer PeerID, ep Endpoint, outgoingOnly bool) (*session, int) {
	match := func(paths *peerPaths) (*session, int) {
		outgoing := 0
		for _, s := range paths.sessions {
			if s.kind != ep.Network || s.closed.Load() || !n.sessionAllowedLocked(s) {
				continue
			}
			remote := s.contactEndpoint()
			// A physical endpoint dial authenticates a server. An inbound QUIC
			// path authenticated the remote client and can serve a known peer.
			if remote == ep.Address && (s.outgoing || !outgoingOnly && s.q != nil) {
				return s, 0
			}
			if s.outgoing && remote.Addr().BitLen() == ep.Address.Addr().BitLen() {
				outgoing++
			}
		}
		return nil, outgoing
	}
	if peer != (PeerID{}) {
		if paths := n.peers[peer]; paths != nil {
			return match(paths)
		}
	} else {
		for _, paths := range n.peers {
			if s, _ := match(paths); s != nil {
				return s, 0
			}
		}
	}
	return nil, 0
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
