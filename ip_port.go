package waysplice

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"gopkg.d7z.net/waysplice/firewall"
	"gopkg.d7z.net/waysplice/internal/protocol"
)

const (
	// MaxIPPacketSize is the largest inner packet accepted by a node, in bytes.
	MaxIPPacketSize = 65535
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

// RecommendedMTU caps limit by MaxIPSize and the preferred path's receive
// and QUIC budgets. A nonpositive limit selects MaxIPSize. An IPv6 limit
// below MinMTU yields zero.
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

const (
	maxPortQueue      = 512
	maxPeerQueue      = 64
	maxPeerBurst      = 128
	peerBurstWindow   = time.Millisecond
	maxReusableIPSize = 1536
	packetHeadroom    = protocol.HeaderSize + protocol.StripeHeaderSize
)

// PortStats holds counters for one IP port. Byte counts cover the inner IP packet.
type PortStats struct {
	ReceivedPackets, ReceivedBytes    uint64
	SentPackets, SentBytes            uint64
	RejectedInbound, RejectedOutbound uint64
	// Firewall drops count local inbound, local outbound and both directions
	// of downstream forwarding, respectively.
	FirewallInbound, FirewallOutbound, FirewallForward uint64
	// Each queue overflow counts once in RejectedOutbound and in the
	// corresponding queue counter. Group delivery counts each rejected peer.
	PeerQueueDrops, DiscoveryQueueDrops uint64
	// Queued includes packets awaiting discovery and excludes in-flight packets.
	Queued   int
	LastDrop string
}

// TransmitResult reports one local submission attempt. A nil Err means the
// transport accepted the packet. Use errors.Is to identify the failure.
type TransmitResult struct {
	Peer                PeerID // Zero if discovery could not identify a peer.
	Source, Destination netip.Addr
	// Transport is "udp", "tcp" or "relay". It can be empty if the attempt
	// ended during discovery, dialing or bandwidth scheduling.
	Transport string
	// Endpoint reports the remote address observed on a direct transport.
	Endpoint netip.AddrPort
	// Circuit contains both endpoints and the intermediate members on a relay.
	Circuit []PeerID
	Err     error
}

// IPPortOptions attaches host callbacks. They run without node or port locks
// and may overlap. Call Node.Close outside receive and transmit callbacks.
type IPPortOptions struct {
	// Deliver receives a complete IP packet and its authenticated sender.
	// The callback may retain the packet unless BorrowReceiveBuffer is set.
	Deliver func(from PeerID, packet []byte)
	// BorrowReceiveBuffer allows reuse of the packet as soon as Deliver returns.
	BorrowReceiveBuffer bool
	// CountRelayHops charges one TTL or Hop Limit per relay on outgoing unicast.
	// Expiry reports ErrHopLimitExceeded. An authenticated probe response
	// triggers a local ICMP error attributed to the responding relay.
	CountRelayHops bool
	// ResolveNextHop chooses a member synchronously for a VIP or downstream
	// destination when WriteIP has no explicit next hop. The packet is read-only
	// for the duration of the call. Return ErrNextHopRequired to use automatic
	// discovery when enabled. Any other error is returned to the writer.
	ResolveNextHop func(destination netip.Addr, packet []byte) (PeerID, error)
	// ObserveTransmit reports each dequeued attempt and failures during discovery
	// or handoff to a peer queue. Immediate write errors and bulk discards have
	// no individual callback. Results for one peer can arrive out of order
	// during multipath transmission or failover. Return promptly.
	ObserveTransmit func(TransmitResult)
}

type outboundPacket struct {
	innerPacket
	frame     []byte // Headroom for both normal and sequenced frames.
	run       uint64
	releaseAt time.Time
	sequence  uint32
	binding   *flowBinding
	pooled    bool
}

var unicastPackets = sync.Pool{New: func() any {
	return &outboundPacket{frame: make([]byte, packetHeadroom+maxReusableIPSize), pooled: true}
}}

func (packet *outboundPacket) payload() []byte {
	return packet.frame[packetHeadroom:]
}

func (packet *outboundPacket) release() {
	if packet.pooled {
		clear(packet.frame)
		*packet = outboundPacket{frame: packet.frame, pooled: true}
		unicastPackets.Put(packet)
	}
}

// IPPort delivers complete IPv4 and IPv6 packets for one attachment.
type IPPort struct {
	node         *Node
	opts         IPPortOptions
	mu           sync.Mutex
	closed       bool
	pending      map[netip.Addr]*pendingLookup
	queues       map[PeerID]*ipQueue
	reorder      map[stripeKey]*reorderFlow
	reorderBytes int
	reorderSweep time.Time
	flows        map[flowKey]*flowBinding
	flowSweep    time.Time
	lookupUntil  map[netip.Addr]time.Time
	stats        PortStats

	tracker                                      firewall.Tracker // Protected by Node.mu, like the current policy.
	deniedInbound, deniedOutbound, deniedForward atomic.Uint64
}

// OpenIPPort attaches the sole IP receiver, including before Start.
func (n *Node) OpenIPPort(opts IPPortOptions) (*IPPort, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.state == closed {
		return nil, ErrNodeClosed
	}
	if n.port != nil || opts.Deliver == nil {
		return nil, errors.New("IP receiver already attached or nil")
	}
	p := &IPPort{node: n, opts: opts, queues: make(map[PeerID]*ipQueue)}
	n.port = p
	return p, nil
}

// Close detaches this receiver and discards pending sends.
func (p *IPPort) Close() {
	p.mu.Lock()
	p.closed = true
	for _, f := range p.reorder {
		if f.timer != nil {
			f.timer.Stop()
		}
	}
	p.reorder = nil
	p.reorderBytes = 0
	p.flows = nil
	p.lookupUntil = nil
	for _, q := range p.pending {
		q.cancel()
		p.discardPacketsLocked(q.packets)
	}
	p.pending = nil
	for peer := range p.queues {
		p.discardQueueLocked(peer, nil)
	}
	p.mu.Unlock()
	n := p.node
	n.mu.Lock()
	if n.port == p {
		n.port = nil
		p.tracker = firewall.Tracker{}
	}
	n.mu.Unlock()
}

// ClearPending returns the number of packets discarded from the peer's queue.
// It requests cancellation of current submissions but cannot recall a packet
// already handed to the transport. Packets awaiting address discovery are unaffected.
func (p *IPPort) ClearPending(peer PeerID) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.discardQueueLocked(peer, nil)
}

func (p *IPPort) rejectOutboundLocked(err error, count int) {
	if count > 0 {
		p.stats.RejectedOutbound += uint64(count)
		p.stats.LastDrop = err.Error()
	}
}

// Stats returns a snapshot of this attachment's queues and traffic.
func (p *IPPort) Stats() PortStats {
	p.mu.Lock()
	defer p.mu.Unlock()
	stats := p.stats
	stats.FirewallInbound = p.deniedInbound.Load()
	stats.FirewallOutbound = p.deniedOutbound.Load()
	stats.FirewallForward = p.deniedForward.Load()
	return stats
}

// WriteIP queues a copy for the specified member. With a zero next hop, primary
// addresses are discovered on demand and groups resolve locally. VIPs and
// downstream destinations use ResolveNextHop or automatic route discovery. Group
// delivery can succeed for a subset when queues fill. Traffic to the same
// peer shares one bounded queue. ErrQueueFull signals local backpressure.
// A packet exceeding the selected peer's receive limit reports ErrPacketTooLarge
// through ObserveTransmit when dequeued.
func (p *IPPort) WriteIP(via PeerID, b []byte) error {
	if len(b) > p.node.o.MaxIPSize {
		return ErrPacketTooLarge
	}
	ip, err := parseInnerPacket(b)
	if err != nil {
		return err
	}
	// Copy before taking the port and node locks. Group queues share one
	// immutable packet whose lifetime extends through the last recipient.
	var packet *outboundPacket
	size := packetHeadroom + len(b)
	if len(b) <= maxReusableIPSize && !p.node.policy.Load().isGroup(ip.destination) {
		packet = unicastPackets.Get().(*outboundPacket)
		packet.frame = packet.frame[:size]
	} else {
		packet = &outboundPacket{frame: make([]byte, size)}
	}
	packet.innerPacket = ip
	binary.BigEndian.PutUint32(packet.frame[protocol.StripeHeaderSize:], uint32(len(b)))
	copy(packet.payload(), b)
	err = p.enqueue(via, packet, p.opts.ResolveNextHop == nil)
	if err == ErrNextHopRequired && p.opts.ResolveNextHop != nil {
		via, err = p.opts.ResolveNextHop(ip.destination, b)
		// The callback can change the topology or detach this port.
		switch {
		case errors.Is(err, ErrNextHopRequired) && p.node.policy.Load().automatic:
			err = p.enqueue(PeerID{}, packet, true)
		case err == nil && via == (PeerID{}):
			err = ErrNextHopRequired
		case err == nil:
			err = p.enqueue(via, packet, false)
		}
	}
	if err != nil {
		packet.release()
	}
	return err
}

// checkSourceLocked validates the sending attachment and the current source grant.
func (p *IPPort) checkSourceLocked(cfg *topologyView, src netip.Addr) error {
	n := p.node
	if err := n.state.runningError(); err != nil {
		return err
	}
	if p.closed {
		return ErrPortClosed
	}
	if !n.memberOf(cfg) {
		return ErrPathPolicy
	}
	if !cfg.allowsAddress(n.id, src, nil) {
		return ErrAddressUnauthorized
	}
	return nil
}

func (p *IPPort) enqueue(via PeerID, packet *outboundPacket, allowAutomatic bool) error {
	ip := packet.innerPacket
	n := p.node
	p.mu.Lock()
	defer p.mu.Unlock()
	n.mu.Lock()
	defer n.mu.Unlock()
	cfg := n.policy.Load()
	if err := p.checkSourceLocked(cfg, ip.source); err != nil {
		return err
	}
	peers, group, err := cfg.groupRecipients(ip.destination)
	if err != nil {
		return err
	}
	if group {
		if via != (PeerID{}) {
			return ErrAddressUnauthorized
		}
		return p.enqueueGroupLocked(cfg, peers, packet)
	}
	peer, err := n.unicastNextHopLocked(via, ip.destination)
	if via == (PeerID{}) {
		if err == ErrNextHopRequired {
			if !allowAutomatic {
				// The host resolves this packet even if a lookup is in flight.
				return err
			}
			if _, err = p.enqueueGatewayLocked(cfg, packet, false); err == ErrPeerUnavailable {
				return p.queueForDiscoveryLocked(cfg, packet)
			}
			return err
		}
		if p.pending[ip.destination] != nil || err == ErrPeerUnavailable && cfg.cluster.ValidPrimary(ip.destination) {
			return p.queueForDiscoveryLocked(cfg, packet)
		}
	}
	if err != nil {
		return err
	}
	if peer == n.id {
		return ErrPeerUnavailable
	}
	return p.enqueuePeerLocked(cfg, peer, packet)
}

func (p *IPPort) enqueueGroupLocked(cfg *topologyView, peers []PeerID, packet *outboundPacket) error {
	n := p.node
	accepted := false
	var rejection error
	enqueue := func(peer PeerID) {
		if peer == n.id {
			return
		}
		err := p.enqueuePeerLocked(cfg, peer, packet)
		if err == nil {
			accepted = true
		} else if rejection == nil || rejection == ErrPathPolicy || err == ErrInstanceConflict {
			rejection = err
		}
	}
	for _, peer := range peers {
		enqueue(peer)
	}
	if cfg.automatic {
		now := time.Now()
		for id, intro := range n.introductions.byPeer {
			if _, known := slices.BinarySearchFunc(peers, id, comparePeer); !known && intro.subscribesToGroup(packet.destination, n.peerPathOverrides[id], now) {
				enqueue(id)
			}
		}
	}
	if accepted {
		return nil
	}
	return rejection
}

// receiveIP returns the buffer only if the actual recipient did not retain it.
// A different port can be attached between frames on the same stream.
func (n *Node) receiveIP(s *session, b []byte, expected *IPPort) []byte {
	ip, err := parseInnerPacket(b)
	n.mu.Lock()
	port := n.port
	if len(b) > n.o.MaxIPSize {
		err = ErrPacketTooLarge
	}
	if err == nil && (!n.usableLocked(s) || !ip.authorizedOn(n, s.remoteIdentity, s.localIdentity)) {
		err = ErrAddressUnauthorized
	}
	if port == nil || expected != nil && expected != port {
		s.traffic.received.Dropped++
		n.mu.Unlock()
		return b
	}
	if err == nil && n.o.InboundPolicy != nil {
		n.mu.Unlock()
		allowed := n.o.InboundPolicy(s.peer, ip.source, ip.destination)
		n.mu.Lock()
		// The host may have replaced the policy or detached this receiver.
		if !allowed {
			err = ErrPathPolicy
		} else if n.port != port || !n.usableLocked(s) || !ip.authorizedOn(n, s.remoteIdentity, s.localIdentity) {
			err = ErrAddressUnauthorized
		}
	}
	if err == nil {
		group := n.policy.Load().isGroup(ip.destination)
		now := time.Now()
		if port.tracker.Allow(n.firewall, &s.firewallPeer, b, true, group, true, now) {
			s.recordIPTrafficLocked(now)
			s.traffic.received.Packets++
			s.traffic.received.BytesReceived += uint64(len(b))
		} else {
			err = ErrFirewallDenied
			if s.firewallPeer.Forwards(ip.destination, group) {
				port.deniedForward.Add(1)
			} else {
				port.deniedInbound.Add(1)
			}
		}
	}
	if err != nil {
		s.traffic.received.Dropped++
	}
	pinReply := err == nil && ip.source != s.remoteIdentity.IPv4 && ip.source != s.remoteIdentity.IPv6 &&
		!n.policy.Load().importRoute(ip.source).Via.IsValid() && n.importsAddressLocked(s.peer, ip.source)
	n.mu.Unlock()
	if err != nil {
		port.rejectInbound(err)
		return b
	}
	port.mu.Lock()
	if port.closed {
		port.mu.Unlock()
		return b
	}
	if pinReply {
		key := packetFlow(ip, b)
		key.source, key.destination = key.destination, key.source
		key.ports = key.ports>>16 | key.ports<<16
		now := time.Now()
		// Preserve an active binding when another gateway sends the same flow.
		pin := port.flows[key]
		if !pin.active(now) && port.canBindFlowLocked(key, now) {
			pin = port.bindFlowLocked(key, s.peer)
		}
		if pin != nil && pin.peer == s.peer {
			pin.refresh(now)
		}
	}
	port.stats.ReceivedPackets++
	port.stats.ReceivedBytes += uint64(len(b))
	port.mu.Unlock()
	port.opts.Deliver(s.peer, b[:len(b):len(b)])
	if port.opts.BorrowReceiveBuffer {
		return b
	}
	return nil
}

func (p *IPPort) rejectInbound(err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.closed {
		p.stats.RejectedInbound++
		p.stats.LastDrop = err.Error()
	}
}

// ApplyFirewall atomically replaces all three rule lists. Tracked flows are
// checked against the new policy in their original direction on next use.
func (n *Node) ApplyFirewall(config firewall.Config) error {
	policy, err := firewall.Compile(config)
	if err != nil {
		return err
	}
	n.mu.Lock()
	if n.state == closed {
		n.mu.Unlock()
		return ErrNodeClosed
	}
	n.firewall = policy
	port := n.port
	if port != nil && config.Outbound != nil && len(config.Inbound)+len(config.Outbound)+len(config.Forward) == 0 {
		port.tracker = firewall.Tracker{}
	}
	n.mu.Unlock()
	if port != nil {
		port.revalidateQueues(nil)
	}
	return nil
}
