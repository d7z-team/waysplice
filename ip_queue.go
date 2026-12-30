package waysplice

import (
	"slices"
	"time"
)

type ipQueue struct {
	instance   InstanceID // Protected by Node.mu; bound once the destination run is known.
	burstUntil time.Time
	lanes      [2]ipLane
}

type ipLane struct {
	path    *session
	packets []*outboundPacket
	bytes   int
	running bool
	current ipSubmission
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

func (q *ipQueue) depth() int {
	if q == nil {
		return 0
	}
	return len(q.lanes[0].packets) + len(q.lanes[1].packets)
}

func (q *ipQueue) queuedBytes(s *session) int {
	for i := range q.lanes {
		if lane := &q.lanes[i]; lane.path == s {
			return lane.bytes
		}
	}
	return 0
}

func (q *ipQueue) laneFor(path *session) *ipLane {
	for i := range q.lanes {
		if q.lanes[i].running && q.lanes[i].path == path {
			return &q.lanes[i]
		}
	}
	for i := range q.lanes {
		l := &q.lanes[i]
		if !l.running || l.path == nil {
			l.path = path
			return l
		}
	}
	// Both previous writes may still be unwinding after a second switch.
	if q.lanes[0].bytes > q.lanes[1].bytes {
		return &q.lanes[1]
	}
	return &q.lanes[0]
}

// enqueuePeerLocked admits a packet to the same per-peer queue for direct writes
// and completed address lookups. The caller holds both port and node locks.
func (p *IPPort) enqueuePeerLocked(cfg *topologyView, peer PeerID, packet *outboundPacket) error {
	n := p.node
	q, target := p.reconcileQueueLocked(peer)
	// A connected target has already passed the session's path policy.
	if !target.connected && n.peerPathModeLocked(peer) == Blocked {
		return ErrPathPolicy
	}
	if !n.ready(cfg) && n.preferredSessionLocked(n.peers[peer], false, &packet.innerPacket) == nil {
		return ErrPathPolicy
	}
	if target.suspended {
		return ErrInstanceConflict
	}
	now := time.Now()
	paths := n.peers[peer]
	if q != nil && paths != nil {
		for i := range q.lanes {
			if s := q.lanes[i].current.session; s.healthy() && s.writeStalled(now) && n.usableLocked(s) {
				s.degradeIPLocked(paths, now, "write stalled")
				p.movePendingLocked(peer, q, paths.active)
			}
		}
	}
	canBurst := target.connected && cfg.members[n.id].BytesPerSecond == 0
	portFull := p.stats.Queued >= maxPortQueue || q == nil && len(p.queues) >= maxPortQueue
	queued := q.depth()
	peerFull := queued >= maxPeerQueue && (queued >= maxPeerBurst || !canBurst || !now.Before(q.burstUntil))
	if portFull || peerFull {
		p.stats.PeerQueueDrops++
		p.rejectOutboundLocked(ErrQueueFull, 1)
		return ErrQueueFull
	}
	if q == nil {
		q = &ipQueue{instance: target.instance}
		// Allow a short initial burst. A steady backlog must not renew it.
		if canBurst {
			q.burstUntil = now.Add(peerBurstWindow)
		}
		p.queues[peer] = q
	}
	var targetPath *session
	if paths != nil {
		targetPath = paths.active
		if paths.split != nil && !cfg.isGroup(packet.destination) {
			targetPath = n.assignPacketLocked(paths, q, packet, now)
		}
	}
	lane := q.laneFor(targetPath)
	lane.packets = append(lane.packets, packet)
	lane.bytes += len(packet.payload())
	p.stats.Queued++
	p.startLaneLocked(peer, q, lane)
	return nil
}

func (p *IPPort) handoffQueue(peer PeerID) {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := p.node
	n.mu.Lock()
	defer n.mu.Unlock()
	if q := p.queues[peer]; q != nil && n.state == running {
		p.movePendingLocked(peer, q, n.preferredSessionLocked(n.peers[peer], false, nil))
	}
}

// A committed write, including a non-cancelable QUIC datagram, stays with
// its worker. Only the backlog follows the newly available path.
func (p *IPPort) movePendingLocked(peer PeerID, q *ipQueue, next *session) {
	if !next.healthy() || next.instance != q.instance {
		return
	}
	for i := range q.lanes {
		l := &q.lanes[i]
		path := l.path
		if path == nil {
			path = l.current.session
		}
		if path == nil || path == next || path.healthy() && !path.closed.Load() || !path.sharesBinding(next) {
			continue
		}
		if l.current.committedPolicy != nil && l.current.session == path {
			l.current.cancel(errNoOutboundPath)
		}
		if len(l.packets) == 0 {
			continue
		}
		dst := &q.lanes[1-i]
		if dst.running && dst.path != next {
			continue
		}
		dst.path = next
		if len(dst.packets) == 0 {
			dst.packets = l.packets
		} else {
			dst.packets = append(dst.packets, l.packets...)
		}
		dst.bytes += l.bytes
		l.packets = nil
		l.bytes = 0
		p.startLaneLocked(peer, q, dst)
	}
}

func (p *IPPort) startLaneLocked(peer PeerID, q *ipQueue, lane *ipLane) {
	if !lane.running {
		lane.running = true
		p.node.wg.Go(func() { p.drainLane(peer, q, lane) })
	}
}

func (p *IPPort) discardQueueLocked(peer PeerID, cause error) int {
	q := p.queues[peer]
	if q == nil {
		return 0
	}
	delete(p.queues, peer)
	count := 0
	for i := range q.lanes {
		lane := &q.lanes[i]
		if lane.current.cancel != nil {
			lane.current.cancel(cause)
			p.finishFlowLocked(lane.current.outboundPacket, false)
		}
		count += p.discardPacketsLocked(lane.packets)
		lane.packets = nil
	}
	if cause != nil {
		p.rejectOutboundLocked(cause, count)
	}
	return count
}

func (p *IPPort) discardPacketsLocked(packets []*outboundPacket) int {
	for _, packet := range packets {
		p.finishFlowLocked(packet, false)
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

func (p *IPPort) revalidateQueues(expiredPeers map[PeerID]bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := p.node
	n.mu.Lock()
	defer n.mu.Unlock()
	for peer := range p.queues {
		q, _ := p.reconcileQueueLocked(peer)
		if q == nil {
			continue
		}
		if n.peerPathModeLocked(peer) == Blocked || expiredPeers[peer] && n.peers[peer] == nil {
			p.discardQueueLocked(peer, ErrPathPolicy)
			continue
		}
		for i := range q.lanes {
			lane := &q.lanes[i]
			if current := &lane.current; current.cancel != nil {
				switch {
				case !current.authorizedBy(n, n.id, peer):
					current.cancel(ErrAddressUnauthorized)
				case current.session != nil && !n.sessionAllowedLocked(current.session):
					current.cancel(ErrPathPolicy)
				case current.session != nil && !current.firewallAllowsLocked(false):
					current.cancel(ErrFirewallDenied)
				}
			}
			before := len(lane.packets)
			lane.packets = slices.DeleteFunc(lane.packets, func(packet *outboundPacket) bool {
				if packet.authorizedBy(n, n.id, peer) {
					return false
				}
				lane.bytes -= len(packet.payload())
				p.finishFlowLocked(packet, false)
				packet.release()
				return true
			})
			dropped := before - len(lane.packets)
			p.stats.Queued -= dropped
			p.rejectOutboundLocked(ErrAddressUnauthorized, dropped)
		}
	}
}
