package waysplice

import (
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"gopkg.d7z.net/waysplice/firewall"
	"gopkg.d7z.net/waysplice/internal/protocol"
)

// MaxIPPacketSize is the largest inner packet accepted by a node, in bytes.
const MaxIPPacketSize = 65535

const (
	maxPortQueue      = 512
	maxPeerQueue      = 64
	maxPeerBurst      = 128
	peerBurstWindow   = time.Millisecond
	maxReusableIPSize = 1536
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
	// during failover. Return promptly to unblock the queue.
	ObserveTransmit func(TransmitResult)
}

type outboundPacket struct {
	innerPacket
	frame        []byte // Includes the length prefix for stream transports.
	pinAfterSend bool
	pooled       bool
}

var unicastPackets = sync.Pool{New: func() any {
	return &outboundPacket{frame: make([]byte, protocol.HeaderSize+maxReusableIPSize), pooled: true}
}}

func (packet *outboundPacket) payload() []byte {
	return packet.frame[protocol.HeaderSize:]
}

func (packet *outboundPacket) release() {
	if packet.pooled {
		clear(packet.frame)
		packet.pinAfterSend = false
		unicastPackets.Put(packet)
	}
}

type ipQueue struct {
	instance   InstanceID // Protected by Node.mu; bound once the destination run is known.
	burstUntil time.Time
	packets    []*outboundPacket
	current    ipSubmission
}

// bindInstance pins the queue to the first known run. An unknown destination
// leaves the existing binding in place while the peer is disconnected.
func (q *ipQueue) bindInstance(instance InstanceID) bool {
	if instance == (InstanceID{}) {
		return true
	}
	if q.instance == (InstanceID{}) {
		q.instance = instance
	}
	return q.instance == instance
}

type ipSubmission struct {
	*outboundPacket
	cancel          context.CancelCauseFunc
	session         *session         // Selected under Node.mu, including while waiting for bandwidth.
	committedPolicy *firewall.Policy // Policy that already accounted for this packet.
}

// IPPort delivers complete IPv4 and IPv6 packets for one attachment.
type IPPort struct {
	node        *Node
	opts        IPPortOptions
	mu          sync.Mutex
	closed      bool
	pending     map[netip.Addr]*pendingLookup
	queues      map[PeerID]*ipQueue
	stalled     map[PeerID]*ipQueue
	flows       map[flowKey]flowBinding
	flowSweep   time.Time
	lookupUntil map[netip.Addr]time.Time
	stats       PortStats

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
// It requests cancellation of the current submission but cannot recall a packet
// already handed to the transport. Packets awaiting address discovery are unaffected.
func (p *IPPort) ClearPending(peer PeerID) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.discardQueueLocked(peer, nil)
}

func (p *IPPort) discardQueueLocked(peer PeerID, cause error) int {
	q := p.queues[peer]
	if q == nil {
		return 0
	}
	if q.current.cancel != nil {
		q.current.cancel(cause)
	}
	delete(p.queues, peer)
	count := p.discardPacketsLocked(q.packets)
	q.packets = nil
	if cause != nil {
		p.rejectOutboundLocked(cause, count)
	}
	return count
}

func (p *IPPort) discardPacketsLocked(packets []*outboundPacket) int {
	for _, packet := range packets {
		packet.release()
	}
	p.stats.Queued -= len(packets)
	return len(packets)
}

// syncInstanceQueue binds a cold queue on first admission and drops work for
// a displaced or suspended run without affecting other peers.
func (p *IPPort) syncInstanceQueue(peer PeerID) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.queues[peer] == nil {
		return
	}
	p.node.mu.Lock()
	defer p.node.mu.Unlock()
	p.reconcileQueueLocked(peer)
}

// The caller holds the port and node locks, in that order.
func (p *IPPort) reconcileQueueLocked(peer PeerID) (*ipQueue, deliveryTarget) {
	target := p.node.deliveryTargetLocked(peer)
	q := p.queues[peer]
	if q != nil && (target.suspended || !q.bindInstance(target.instance)) {
		p.discardQueueLocked(peer, ErrInstanceConflict)
		return nil, target
	}
	return q, target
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
	size := protocol.HeaderSize + len(b)
	if len(b) <= maxReusableIPSize && !p.node.policy.Load().isGroup(ip.destination) {
		packet = unicastPackets.Get().(*outboundPacket)
		packet.frame = packet.frame[:size]
	} else {
		packet = &outboundPacket{frame: make([]byte, size)}
	}
	packet.innerPacket = ip
	binary.BigEndian.PutUint32(packet.frame, uint32(len(b)))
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
		if err == ErrNextHopRequired && !allowAutomatic {
			// The host resolves this packet even if a lookup is in flight.
			return err
		}
		if p.pending[ip.destination] != nil || err == ErrPeerUnavailable && cfg.cluster.ValidPrimary(ip.destination) {
			return p.queueForDiscoveryLocked(cfg, packet)
		}
		if err == ErrNextHopRequired {
			peer, packet.pinAfterSend, err = p.resolveGatewayLocked(ip, packet.payload(), false)
			if err == ErrPeerUnavailable {
				return p.queueForDiscoveryLocked(cfg, packet)
			}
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

// enqueuePeerLocked admits a packet to the same per-peer queue for direct writes
// and completed address lookups. The caller holds both port and node locks.
func (p *IPPort) enqueuePeerLocked(cfg *topologyView, peer PeerID, packet *outboundPacket) error {
	n := p.node
	if n.peerPathModeLocked(peer) == Blocked || !n.ready(cfg) && n.preferredSessionLocked(n.peers[peer], false, &packet.innerPacket) == nil {
		return ErrPathPolicy
	}
	q, target := p.reconcileQueueLocked(peer)
	if target.suspended {
		return ErrInstanceConflict
	}
	canBurst := func() bool {
		return target.connected && cfg.members[n.id].BytesPerSecond == 0
	}
	portFull := p.stats.Queued >= maxPortQueue || q == nil && len(p.queues) >= maxPortQueue
	peerFull := q != nil && len(q.packets) >= maxPeerQueue &&
		(len(q.packets) >= maxPeerBurst || !canBurst() || !time.Now().Before(q.burstUntil))
	if portFull || peerFull {
		p.stats.PeerQueueDrops++
		p.rejectOutboundLocked(ErrQueueFull, 1)
		return ErrQueueFull
	}
	if q == nil {
		q = &ipQueue{instance: target.instance}
		// Only a fresh queue gets extra room. Sustained backlog must not renew it.
		if canBurst() {
			q.burstUntil = time.Now().Add(peerBurstWindow)
		}
		p.queues[peer] = q
		n.wg.Go(func() { p.drainPeerQueue(peer, q) })
	}
	q.packets = append(q.packets, packet)
	p.stats.Queued++
	return nil
}

// receiveIP returns the buffer only if the actual recipient did not retain it.
// A different port can be attached between frames on the same stream.
func (n *Node) receiveIP(s *session, b []byte) []byte {
	ip, err := parseInnerPacket(b)
	n.mu.Lock()
	port := n.port
	if len(b) > n.o.MaxIPSize {
		err = ErrPacketTooLarge
	}
	if err == nil && (!n.usableLocked(s) || !ip.authorizedOn(n, s.remoteIdentity, s.localIdentity)) {
		err = ErrAddressUnauthorized
	}
	if port == nil {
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
		} else {
			err = ErrFirewallDenied
			if s.firewallPeer.Forwards(ip.destination, group) {
				port.deniedForward.Add(1)
			} else {
				port.deniedInbound.Add(1)
			}
		}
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
		if pin := port.flows[key]; pin.peer == s.peer || !now.Before(pin.until) {
			port.rememberFlowLocked(key, s.peer, now)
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
