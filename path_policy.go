package waysplice

import (
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"time"

	"gopkg.d7z.net/waysplice/pki"
)

// PathMode controls which paths the local node can use and prefer for a peer.
// Static paths are outbound connections through configured entrypoints.
// Member.Transit controls relaying for others.
type PathMode uint8

const (
	Auto PathMode = iota
	DirectOnly
	PreferDirect
	RelayOnly
	Blocked
	PreferStatic
	StaticOnly
)

var (
	defaultPathModes = []PathMode{Auto, DirectOnly, PreferDirect}
	memberPathModes  = slices.Concat(defaultPathModes, []PathMode{RelayOnly, PreferStatic, StaticOnly})
)

// PathPolicyModes returns the choices for PathPolicy.Default and PathPolicy.Peers.
// Blocked is reserved for identity overrides and conflicting restrictions.
func PathPolicyModes() (defaults, peers []PathMode) {
	return slices.Clone(defaultPathModes), slices.Clone(memberPathModes)
}

func (m PathMode) allowsDirect() bool { return m == StaticOnly || m.allowsDynamicDirect() }

func (m PathMode) allowsDynamicDirect() bool {
	return m == Auto || m == PreferDirect || m == DirectOnly || m == PreferStatic
}

func (m PathMode) allowsRelay() bool {
	return m == Auto || m == PreferDirect || m == RelayOnly || m == PreferStatic
}

func (m PathMode) String() string {
	switch m {
	case Auto:
		return "auto"
	case DirectOnly:
		return "direct-only"
	case PreferDirect:
		return "prefer-direct"
	case RelayOnly:
		return "relay-only"
	case Blocked:
		return "blocked"
	case PreferStatic:
		return "prefer-static"
	case StaticOnly:
		return "static-only"
	default:
		return fmt.Sprintf("PathMode(%d)", m)
	}
}

func (m PathMode) intersect(other PathMode) PathMode {
	if m == other {
		return m
	}
	// Preferences yield to stronger preferences and to all hard restrictions.
	for _, mode := range [...]PathMode{Auto, PreferDirect, PreferStatic} {
		if m == mode {
			return other
		}
		if other == mode {
			return m
		}
	}
	if m == StaticOnly && other == DirectOnly || m == DirectOnly && other == StaticOnly {
		return StaticOnly
	}
	return Blocked
}

// WithUpstream limits the mode for peer to a direct path to the configured
// upstream or a relay path to any other peer. A zero upstream leaves m unchanged.
func (m PathMode) WithUpstream(peer, upstream PeerID) PathMode {
	if upstream == (PeerID{}) {
		return m
	}
	if peer == upstream {
		return m.intersect(DirectOnly)
	}
	return m.intersect(RelayOnly)
}

// PathPolicy sets the default endpoint mode and exceptions for certified
// cluster primary addresses. Either primary applies to the entire member.
// The zero value allows both direct and relayed paths.
type PathPolicy struct {
	Default PathMode
	Peers   map[netip.Addr]PathMode
}

// Equal compares the default mode and all configured exceptions.
func (p PathPolicy) Equal(other PathPolicy) bool {
	return p.Default == other.Default && maps.Equal(p.Peers, other.Peers)
}

// Validate checks the policy against the cluster's primary address plan.
func (p PathPolicy) Validate(cluster pki.Cluster, local pki.Addresses) error {
	if !slices.Contains(defaultPathModes, p.Default) {
		return errors.New("default must be auto, prefer-direct or direct-only")
	}
	for ip, mode := range p.Peers {
		if !cluster.ValidPrimary(ip) || ip == local.IPv4 || ip == local.IPv6 {
			return fmt.Errorf("peers: %s must be another member's cluster primary address", ip)
		}
		if !slices.Contains(memberPathModes, mode) {
			return fmt.Errorf("peers: invalid path mode %s for %s", mode, ip)
		}
	}
	return nil
}

// ModeFor combines a member's primary address rules before topology restrictions.
// Either address may be zero if only one is known.
func (p PathPolicy) ModeFor(first, second netip.Addr) PathMode {
	if len(p.Peers) == 0 {
		return p.Default
	}
	a, hasFirst := p.Peers[first]
	b, hasSecond := p.Peers[second]
	switch {
	case hasFirst && hasSecond:
		return a.intersect(b)
	case hasFirst:
		return a
	case hasSecond:
		return b
	default:
		return p.Default
	}
}

func (n *Node) checkSession(s *session) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.checkSessionLocked(s)
}

func (n *Node) usableLocked(s *session) bool {
	return n.checkSessionLocked(s) == nil
}

func (n *Node) checkSessionLocked(s *session) error {
	// Registration can retire a path before its socket closes.
	paths := n.peers[s.peer]
	if s.closed.Load() || paths == nil || !slices.Contains(paths.sessions, s) {
		return net.ErrClosed
	}
	if !n.sessionAllowedLocked(s) {
		return ErrPathPolicy
	}
	return nil
}

func (n *Node) sessionAllowedLocked(s *session) bool {
	return time.Now().Before(s.until) && n.pathAllowedLocked(s)
}

func (n *Node) pathAllowedLocked(s *session) bool {
	return s.transportAllowedLocked() && (len(s.path) == 0 || s.lease != nil && s.lease.allowedLocked())
}

func (s *session) pathModeLocked() PathMode {
	_, mode := s.n.peerPathModesLocked(s.peer, s.remoteIdentity.Addresses)
	return mode
}

func (s *session) transportAllowedLocked() bool {
	mode := s.pathModeLocked()
	if len(s.path) != 0 {
		return mode.allowsRelay()
	}
	return mode.allowsDynamicDirect() || mode == StaticOnly && s.usesStaticEntry()
}

// Only an accepted direct session can carry a peer's request for return traffic.
func (s *session) preference(mode PathMode) string {
	if s.lease != nil || len(s.path) != 0 {
		return ""
	}
	switch mode {
	case PreferDirect:
		return "direct"
	case PreferStatic, StaticOnly:
		if s.usesStaticEntry() {
			return "static"
		}
	case Auto:
		if !s.outgoing && s.traffic.remote.Preferred {
			return "peer"
		}
	}
	return ""
}

func (n *Node) peerPathModeLocked(peer PeerID) PathMode {
	_, mode := n.peerPathModesLocked(peer, pki.Addresses{})
	return mode
}

func (n *Node) peerPathModesLocked(peer PeerID, addresses pki.Addresses) (configured, effective PathMode) {
	p := n.policy.Load()
	override := n.peerPathOverrides[peer]
	if override != Blocked && len(n.pathPolicy.Peers) != 0 && addresses == (pki.Addresses{}) {
		addresses = n.peerAddressesLocked(peer)
	}
	configured = n.pathPolicy.ModeFor(addresses.IPv4, addresses.IPv6).intersect(override)
	if configured == Blocked || peer == (PeerID{}) || !n.memberOf(p) {
		return configured, Blocked
	}
	effective = configured.WithUpstream(peer, n.o.UpstreamPeer)
	m := p.members[n.id]
	if (m.Restricted || p.members[peer].Restricted) && !slices.Contains(m.Links, peer) {
		effective = effective.intersect(RelayOnly)
	}
	return configured, effective
}

// ApplyPathPolicy replaces the address-based policy and closes disallowed paths.
// It takes a private copy and may be called before Start.
func (n *Node) ApplyPathPolicy(policy PathPolicy) error {
	n.mu.Lock()
	if n.state == closed || n.ctx.Err() != nil {
		n.mu.Unlock()
		return ErrNodeClosed
	}
	if err := policy.Validate(n.Cluster(), n.Addresses()); err != nil {
		n.mu.Unlock()
		return err
	}
	policy.Peers = maps.Clone(policy.Peers)
	for peer, paths := range n.peers {
		a := n.peerAddressesLocked(peer)
		if policy.ModeFor(a.IPv4, a.IPv6) != n.pathPolicy.ModeFor(a.IPv4, a.IPv6) {
			paths.resetPreferenceHistory()
		}
	}
	n.pathPolicy = policy
	n.mu.Unlock()
	n.enforcePathPolicy()
	return nil
}

// SetPeerPathPolicy applies a local policy to a node public-key identity and prunes
// disallowed paths. A valid remote identity may be configured before discovery
// or Start. Auto clears its override.
func (n *Node) SetPeerPathPolicy(peer PeerID, mode PathMode) error {
	if peer == n.id || peer == (PeerID{}) || mode != Blocked && !slices.Contains(memberPathModes, mode) {
		return ErrPathPolicy
	}
	n.mu.Lock()
	if n.state == closed {
		n.mu.Unlock()
		return ErrNodeClosed
	}
	if paths := n.peers[peer]; paths != nil && n.peerPathOverrides[peer] != mode {
		paths.resetPreferenceHistory()
	}
	if mode == Auto {
		delete(n.peerPathOverrides, peer)
	} else {
		n.peerPathOverrides[peer] = mode
	}
	n.mu.Unlock()
	n.enforcePathPolicy()
	return nil
}

// PeerPathPolicy returns the combined local policy and the mode allowed by the
// topology and upstream restriction. It does not report whether a path is established.
// The effective mode is Blocked for an invalid or local identity or a closed node.
func (n *Node) PeerPathPolicy(peer PeerID) (configured, effective PathMode) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.peerPathPolicyLocked(peer)
}

// PeerPathPolicyByIP reports the policy for a cluster primary address and its
// known owner. With an unknown owner, only the configured mode is meaningful.
func (n *Node) PeerPathPolicyByIP(primary netip.Addr) (peer PeerID, configured, effective PathMode) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if !n.Cluster().ValidPrimary(primary) {
		return PeerID{}, Blocked, Blocked
	}
	peer = n.ownerLocked(primary)
	if peer == (PeerID{}) {
		return peer, n.pathPolicy.ModeFor(primary, netip.Addr{}), Blocked
	}
	configured, effective = n.peerPathPolicyLocked(peer)
	return peer, configured, effective
}

func (n *Node) peerPathPolicyLocked(peer PeerID) (configured, effective PathMode) {
	configured, effective = n.peerPathModesLocked(peer, pki.Addresses{})
	if peer == n.id || n.state == closed {
		effective = Blocked
	}
	return configured, effective
}

func (n *Node) enforcePathPolicy() {
	n.prunePaths()
	n.mu.Lock()
	for _, paths := range n.peers {
		if paths.split != nil && !n.canSplitLocked(paths.active, paths.split.secondary) {
			paths.stopSplit("policy")
		}
		if paths.active != nil && !paths.active.healthy() {
			n.ensureActiveLocked(paths, time.Now(), "policy")
		}
	}
	n.mu.Unlock()
	n.udpWrites.Lock()
	//nolint:staticcheck // This barrier waits for UDP writes admitted under the previous policy.
	n.udpWrites.Unlock()
}

type deniedEndpoint struct {
	peer      PeerID
	addresses pki.Addresses
	expires   time.Time
}

func (n *Node) prunePaths() {
	n.mu.Lock()
	now := time.Now()
	maps.DeleteFunc(n.withdrawnIPv6, func(_ netip.Addr, until time.Time) bool { return !now.Before(until) })
	maps.DeleteFunc(n.lookupMisses, func(_ netip.Addr, miss lookupMiss) bool { return now.Sub(miss.at) >= queryRetention })
	maps.DeleteFunc(n.observations, func(_ observer, entry observation) bool {
		return !now.Before(entry.expires)
	})
	n.introductions.prune(now)
	for ep, entry := range n.deniedUDP {
		_, mode := n.peerPathModesLocked(entry.peer, entry.addresses)
		if !now.Before(entry.expires) || n.contactAllowed(mode, Endpoint{"udp", ep}, false) {
			delete(n.deniedUDP, ep)
		}
	}
	var dead []*session
	expiredPeers := make(map[PeerID]bool)
	for peer, paths := range n.peers {
		var authorized bool
		for _, s := range slices.Backward(paths.sessions) {
			authorized = authorized || now.Before(s.until)
			if n.sessionAllowedLocked(s) && !n.retireRelayLocked(paths, s, now) {
				continue
			}
			if s.q != nil && !s.transportAllowedLocked() {
				ep := s.remoteEndpoint()
				n.deniedUDP[ep] = deniedEndpoint{s.peer, s.remoteIdentity.Addresses, now.Add(introductionLifetime)}
			}
			n.removeSessionLocked(s)
			dead = append(dead, s)
		}
		// Losing every credential withdraws the backlog. Losing an allowed
		// transport leaves queued packets free to dial the same identity.
		if !authorized && len(paths.sessions) == 0 {
			expiredPeers[peer] = true
		}
	}
	port := n.port
	var leases []*circuitLease
	for l := range n.circuits {
		if !l.allowedLocked() {
			leases = append(leases, l)
		}
	}
	n.mu.Unlock()
	if port != nil {
		port.revalidateQueues(expiredPeers)
	}
	for _, s := range dead {
		s.close()
	}
	for _, l := range leases {
		l.close()
	}
}

type policySocket struct {
	net.PacketConn
	n *Node
}

func (p *policySocket) WriteTo(b []byte, a net.Addr) (int, error) {
	p.n.udpWrites.RLock()
	defer p.n.udpWrites.RUnlock()
	if !p.n.endpointAllowed("udp", addrPort(a), false) {
		return 0, ErrPathPolicy
	}
	return p.PacketConn.WriteTo(b, a)
}

func (p *policySocket) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		n, a, e := p.PacketConn.ReadFrom(b)
		if e != nil {
			return n, a, e
		}
		if p.n.endpointAllowed("udp", addrPort(a), true) {
			return n, a, nil
		}
	}
}

func (n *Node) endpointAllowed(network string, ep netip.AddrPort, in bool) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.endpointAllowedLocked(network, ep, in)
}

// Only configured WebSockets can supply a DNS result. A TCP source key
// (port zero) identifies an inbound host, never an outbound entry.
func (n *Node) contactAllowed(mode PathMode, ep Endpoint, webSocket bool) bool {
	if mode == StaticOnly {
		return webSocket || ep.Address.Port() != 0 && n.staticEndpoints[ep]
	}
	return mode.allowsDynamicDirect()
}

func (n *Node) endpointAllowedLocked(network string, ep netip.AddrPort, in bool) bool {
	if !ep.IsValid() {
		return false
	}
	webSocket := !in && network == "ws"
	if webSocket {
		network = "tcp"
	}
	key := Endpoint{Network: network, Address: ep}
	tcpAccept := in && network == "tcp"
	if tcpAccept {
		key = key.tcpSourceKey()
	}
	pinned := n.o.UpstreamPeer != (PeerID{})
	if pinned && (!webSocket && !n.staticEndpoints[key] || !n.peerPathModeLocked(n.o.UpstreamPeer).allowsDirect()) {
		return false
	}
	p := n.policy.Load()
	restricted := !n.memberOf(p) || p.members[n.id].Restricted
	if tcpAccept && !restricted {
		return true
	}
	allowed, denied := false, false
	for _, a := range p.endpointOwners[key] {
		if a == n.id {
			continue
		}
		if n.contactAllowed(n.peerPathModeLocked(a), key, webSocket) {
			allowed = true
		} else {
			denied = true
		}
	}
	if tcpAccept {
		return allowed
	}
	if denied || restricted && !allowed {
		return false
	}
	now := time.Now()
	if network == "udp" {
		if entry, ok := n.deniedUDP[ep]; ok && now.Before(entry.expires) {
			_, mode := n.peerPathModesLocked(entry.peer, entry.addresses)
			denied = !n.contactAllowed(mode, key, webSocket)
		}
	}
	// A forwarded address claim cannot displace an explicitly pinned endpoint.
	if !allowed && !pinned {
		for a, until := range n.introductions.byEndpoint[key] {
			if now.Before(until) && !n.contactAllowed(n.peerPathModeLocked(a), key, webSocket) {
				denied = true
				break
			}
		}
	}
	if !denied || network != "udp" {
		return !denied
	}
	// A signed address claim is not exclusive ownership of an existing QUIC path.
	for _, paths := range n.peers {
		for _, s := range paths.sessions {
			if s.q != nil && !s.closed.Load() && s.remoteEndpoint() == ep && n.sessionAllowedLocked(s) {
				return true
			}
		}
	}
	return false
}
