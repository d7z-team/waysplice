package waysplice

import (
	"cmp"
	"crypto/tls"
	"maps"
	"net/netip"
	"slices"
	"time"

	"gopkg.d7z.net/waysplice/firewall"
	"gopkg.d7z.net/waysplice/pki"
)

// PathStatus describes one established path to Peer. Active marks the preferred
// path. Sending includes it and any path selected to share traffic, even when
// idle. See TransmitResult for the path used by a packet.
type PathStatus struct {
	Addresses                   pki.Addresses
	NodeSerial, LocalNodeSerial string
	AuthorizedUntil             time.Time
	Peer                        PeerID
	// Instance identifies the authenticated remote run.
	Instance InstanceID
	// Transport is "udp" (QUIC), "tcp", "ws", "wss", or "relay" (an end-to-end circuit).
	Transport string
	// ALPN is the TLS application protocol negotiated on this path.
	ALPN                          string
	TLSGroup                      tls.CurveID
	TLSVersion                    uint16
	GrantSerial, LocalGrantSerial string
	Groups                        []string `json:",omitempty"`
	GrantExpires                  time.Time
	// Endpoint is the physical peer address for a direct path. It is zero for a relay.
	Endpoint netip.AddrPort
	// Outgoing is true if the local node opened the session.
	Outgoing bool
	// Preference is the local selection bias ("static", "peer", "direct" or empty).
	Preference string `json:",omitempty"`
	// Circuit lists the local endpoint, intermediate relays and peer on a relayed path.
	Circuit []PeerID
	// FirstHop is the direct session carrying this circuit, even if another
	// session to the same relay is now preferred.
	FirstHop *RelayHop `json:",omitempty"`
	// RTT and Jitter are smoothed end-to-end measurements, zero until the first successful probe.
	RTT, Jitter time.Duration
	// QualityCost includes smoothed jitter and measured loss.
	QualityCost time.Duration
	Failures    int
	// LastProbeSuccess is zero until the first authenticated Ping reply.
	LastProbeSuccess time.Time `json:",omitzero"`
	// Only the preferred path reports peer-wide queue and scheduling decisions.
	LastSwitch       time.Time `json:",omitzero"`
	SwitchReason     string    `json:",omitempty"`
	PeerQueued       int
	QualityHoldUntil time.Time `json:",omitzero"`
	SplitState       string    `json:",omitempty"` // "trial", "active", or "draining"
	LastSplitReason  string    `json:",omitempty"`
	// PathQueued excludes in-flight submissions.
	PathQueued      int
	Active, Sending bool
	// Degraded reports IP delivery problems even if probes still succeed.
	Degraded bool
	// Rates count inner IP bytes during the latest successful probe interval.
	SendBytesPerSecond, ReceiveBytesPerSecond, DeliveryBytesPerSecond uint64
	// StripedPackets counts sequenced IP packets sent over this path.
	StripedPackets uint64
	// The peer reports cumulative rejections and reorder window expirations or overflows.
	RemoteDrops, ReorderTimeouts uint64
	// RemoteIPLimit is the peer's authenticated receive ceiling for complete IP packets.
	RemoteIPLimit int
	// DatagramSize is the current QUIC payload budget in bytes. QUIC counters apply to UDP paths.
	DatagramSize                     int64
	QUICBytesSent, QUICBytesReceived uint64
	QUICPacketsLost, QUICPacketsSent uint64
	CongestionWindow                 uint64
	StreamFallbacks                  uint64
	// StreamCheckFailures counts consecutive failures despite a successful small Ping.
	StreamCheckFailures int `json:",omitempty"`
	// StreamRecoveredAt records when this outbound connection replaced a stalled one.
	StreamRecoveredAt time.Time `json:",omitzero"`
}

// RelayHop identifies the adjacent relay and its observed physical endpoint.
type RelayHop struct {
	Addresses pki.Addresses
	Transport string
	Endpoint  netip.AddrPort
}

// UnderlayFamily identifies the direct endpoint family or the first relay leg.
func (p *PathStatus) UnderlayFamily() string {
	target := p.Endpoint
	if p.FirstHop != nil {
		target = p.FirstHop.Endpoint
	}
	if target.Addr().Is6() {
		return "IPv6"
	}
	if target.Addr().Is4() {
		return "IPv4"
	}
	return ""
}

// Paths returns a snapshot ordered by peer, preferred path first, then transport.
func (n *Node) Paths() []PathStatus {
	n.mu.Lock()
	out := make([]PathStatus, 0, n.sessionCount)
	sessions := make([]*session, 0, n.sessionCount)
	for _, paths := range n.peers {
		active := n.preferredSessionLocked(paths, false, nil)
		for _, s := range paths.sessions {
			sessions = append(sessions, s)
			out = append(out, s.pathStatusLocked(active == s))
		}
	}
	port := n.port
	n.mu.Unlock()
	if port != nil {
		port.mu.Lock()
		for i := range out {
			out[i].readQueueLocked(port, sessions[i])
		}
		port.mu.Unlock()
	}
	slices.SortFunc(out, comparePaths)
	return out
}

func comparePaths(a, b PathStatus) int {
	if c := comparePeer(a.Peer, b.Peer); c != 0 {
		return c
	}
	if a.Active != b.Active {
		if a.Active {
			return -1
		}
		return 1
	}
	return cmp.Or(cmp.Compare(a.Transport, b.Transport), a.Endpoint.Compare(b.Endpoint))
}

// PathCounts counts registered direct neighbors, direct paths and relayed paths.
func (n *Node) PathCounts() (neighbors, direct, relayed int) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, peer := range n.peers {
		before := direct
		for _, s := range peer.sessions {
			if s.kind == "relay" {
				relayed++
			} else {
				direct++
			}
		}
		if direct > before {
			neighbors++
		}
	}
	return
}

// PreferredPath returns the currently preferred established path for general traffic
// to peer. It performs no I/O and returns false if no authorized session is usable.
// On a direct path Peer is the next hop. On a relay path Circuit[1] is the next hop.
func (n *Node) PreferredPath(peer PeerID) (PathStatus, bool) {
	n.mu.Lock()
	s := n.preferredSessionLocked(n.peers[peer], false, nil)
	if s == nil {
		n.mu.Unlock()
		return PathStatus{}, false
	}
	out := s.pathStatusLocked(true)
	port := n.port
	n.mu.Unlock()
	if port != nil {
		port.mu.Lock()
		out.readQueueLocked(port, s)
		port.mu.Unlock()
	}
	return out, true
}

func (st *PathStatus) readQueueLocked(port *IPPort, s *session) {
	q := port.queues[st.Peer]
	if q == nil {
		return
	}
	if st.Active {
		st.PeerQueued = q.depth()
	}
	for i := range q.lanes {
		lane := &q.lanes[i]
		if lane.path == s || lane.path == nil && st.Active {
			st.PathQueued += len(lane.packets)
		}
	}
}

type pathSerials struct {
	node, localNode, grant, localGrant string
}

// The caller holds Node.mu while reading the session's authorization and path.
func (s *session) pathStatusLocked(active bool) PathStatus {
	// The handshake chains are immutable for the lifetime of a session.
	if s.serials.node == "" {
		s.serials = pathSerials{
			node:       s.state.PeerCertificates[0].SerialNumber.String(),
			localNode:  s.localNode[0].SerialNumber.String(),
			grant:      s.remoteGrant[0].SerialNumber.String(),
			localGrant: s.localGrant[0].SerialNumber.String(),
		}
	}
	paths := s.n.peers[s.peer]
	st := PathStatus{
		Outgoing: s.outgoing, Preference: s.preference(s.pathModeLocked()),
		Active: active, Sending: active || paths.isSecondary(s), Degraded: s.ipDegraded(),
		SendBytesPerSecond: s.traffic.sendRate, ReceiveBytesPerSecond: s.traffic.receiveRate, DeliveryBytesPerSecond: s.traffic.deliveryRate,
		StripedPackets: s.traffic.striped, RemoteDrops: s.traffic.remote.Dropped, ReorderTimeouts: s.traffic.remote.ReorderTimeouts,
		Addresses: s.remoteIdentity.Addresses,
		Peer:      s.peer, Instance: s.instance,
		Groups:    slices.Clone(s.remoteIdentity.Groups),
		Transport: s.kind, Endpoint: s.remoteEndpoint(), Circuit: slices.Clone(s.path),
		RTT: s.rtt, Jitter: s.jitter, Failures: s.failures, LastProbeSuccess: s.lastProbeSuccess,
		RemoteIPLimit: s.remoteIPLimit, DatagramSize: s.budget.Load(), StreamFallbacks: s.overflow.Load(),
		ALPN: s.state.NegotiatedProtocol, TLSGroup: s.state.CurveID, TLSVersion: s.state.Version,
		AuthorizedUntil: s.until, GrantExpires: s.remoteGrant[0].NotAfter,
		NodeSerial: s.serials.node, LocalNodeSerial: s.serials.localNode,
		GrantSerial: s.serials.grant, LocalGrantSerial: s.serials.localGrant,
	}
	if s.rtt != 0 {
		st.QualityCost = s.smoothedCost()
	}
	if active {
		st.LastSwitch, st.SwitchReason = paths.lastSwitch, paths.switchReason
		if until := paths.lastSwitch.Add(pathHoldDown); time.Now().Before(until) {
			st.QualityHoldUntil = until
		}
		st.LastSplitReason = paths.splitReason
		if split := paths.split; split != nil {
			st.SplitState = split.state
		}
	}
	if s.lease != nil {
		leg := s.lease.legs[0]
		st.FirstHop = &RelayHop{Addresses: leg.remoteIdentity.Addresses, Transport: leg.kind, Endpoint: leg.remoteEndpoint()}
	}
	if s.q != nil {
		st.StreamCheckFailures, st.StreamRecoveredAt = s.streamCheck.failures, s.streamCheck.recoveredAt
		q := s.q.ConnectionStats()
		st.QUICBytesSent, st.QUICBytesReceived = q.BytesSent, q.BytesReceived
		st.QUICPacketsLost, st.QUICPacketsSent, st.CongestionWindow = q.PacketsLost, q.PacketsSent, q.CongestionWindow
	}
	return st
}

// PortStats snapshots the attached IP port without holding the node lock during queue inspection.
func (n *Node) PortStats() PortStats {
	n.mu.Lock()
	port := n.port
	n.mu.Unlock()
	if port == nil {
		return PortStats{}
	}
	return port.Stats()
}

// ControlStatus describes local node readiness and cumulative transport activity.
type ControlStatus struct {
	TopologyRead bool     `json:",omitempty"`
	Groups       []string `json:",omitempty"`
	Firewall     firewall.Status
	Peer         PeerID
	UpstreamPeer PeerID `json:",omitzero"`
	// Instance identifies this Node for its lifetime.
	Instance     InstanceID
	NodeExpires  time.Time
	NodeSerial   string
	GrantSerial  string
	GrantExpires time.Time
	// AuthorizedUntil bounds local credentials across all three usages, including
	// CA and host-imposed limits. Zero means no credential set is authorized.
	AuthorizedUntil time.Time
	Started, Closed bool
	// LastError records the most recent failed peer connection attempt.
	LastError string
	// ListenerErrors records terminal listener errors keyed by udp4, udp6, tcp4 or tcp6.
	ListenerErrors map[string]string
	// Ready means local membership and credentials are valid, including before Start.
	Ready bool
	// Circuits counts relay circuits reserved at this node, including those being established.
	Circuits int
	// BytesScheduled counts bytes admitted by the shaper before the transport write.
	BytesScheduled uint64
	// DialFailures counts failed physical endpoint dials.
	DialFailures uint64
	// LookupTimeouts counts first-response timeouts on normal query budgets,
	// including requests recovered on a backup path.
	LookupTimeouts uint64
	// LookupLimitDrops excludes duplicates rejected by the replay window.
	LookupLimitDrops uint64
	// DiscoveryTimeDrops counts introductions and lookups outside the accepted time window.
	DiscoveryTimeDrops uint64
	// RejectedInboundHandshakes counts direct connections refused by this node
	// because all inbound handshake slots were occupied.
	RejectedInboundHandshakes uint64
}

// ControlStatus returns a snapshot of this node. Started indicates that I/O has started.
func (n *Node) ControlStatus() ControlStatus {
	n.mu.Lock()
	defer n.mu.Unlock()
	credentials := n.cred.Load()
	leaf := credentials.cmsSigner.Leaf
	var tracker *firewall.Tracker
	if n.port != nil {
		tracker = &n.port.tracker
	}
	filter := n.firewall.Status(tracker)
	if n.port != nil {
		filter.DroppedInbound = n.port.deniedInbound.Load()
		filter.DroppedOutbound = n.port.deniedOutbound.Load()
		filter.DroppedForward = n.port.deniedForward.Load()
	}
	return ControlStatus{
		TopologyRead:              credentials.identity.TopologyRead,
		Groups:                    slices.Clone(credentials.identity.Groups),
		Firewall:                  filter,
		Peer:                      n.id,
		UpstreamPeer:              n.o.UpstreamPeer,
		Instance:                  n.instance,
		NodeExpires:               credentials.Node.Leaf.NotAfter,
		NodeSerial:                credentials.Node.Leaf.SerialNumber.String(),
		GrantSerial:               leaf.SerialNumber.String(),
		GrantExpires:              leaf.NotAfter,
		AuthorizedUntil:           credentials.until,
		Started:                   n.state == running,
		Closed:                    n.state == closed,
		Ready:                     n.state != closed && n.ready(n.policy.Load()),
		Circuits:                  len(n.circuits),
		BytesScheduled:            n.shaper.bytesScheduled.Load(),
		DialFailures:              n.dialFailures.Load(),
		LookupTimeouts:            n.lookupTimeouts.Load(),
		LookupLimitDrops:          n.lookupLimitDrops,
		DiscoveryTimeDrops:        n.discoveryTimeDrops.Load(),
		RejectedInboundHandshakes: n.handshakeRejections,
		LastError:                 n.lastConnectError,
		ListenerErrors:            maps.Clone(n.listenerErrors),
	}
}

// ExitStatus summarizes eligible advertisements for an imported default route.
// Established counts gateways with an allowed session authorized for the default route.
type ExitStatus struct {
	Prefix                  netip.Prefix
	Advertised, Established int
}

// DefaultRoutes reports availability without probing a synthetic destination.
func (n *Node) DefaultRoutes() []ExitStatus {
	n.mu.Lock()
	defer n.mu.Unlock()
	var exits []ExitStatus
	now := time.Now()
	for _, r := range n.policy.Load().accept {
		if r.Prefix.Bits() != 0 {
			continue
		}
		status := ExitStatus{Prefix: r.Prefix}
		for peer, intro := range n.introductions.byPeer {
			if r.Via.IsValid() && r.Via != intro.IPv4 && r.Via != intro.IPv6 {
				continue
			}
			if now.Before(intro.retryAfter) || !slices.Contains(intro.RoutedPrefixes, r.Prefix) {
				continue
			}
			if _, mode := n.peerPathModesLocked(peer, intro.Addresses); !intro.active(mode, now) {
				continue
			}
			status.Advertised++
			paths := n.peers[peer]
			if paths == nil {
				continue
			}
			for _, s := range paths.sessions {
				if !s.closed.Load() && n.sessionAllowedLocked(s) && slices.Contains(s.remoteIdentity.RoutedPrefixes, r.Prefix) {
					status.Established++
					break
				}
			}
		}
		exits = append(exits, status)
	}
	return exits
}
