package waysplice

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/quic-go/quic-go"
)

// The next queued packet may establish a fresh path. An actual dial failure
// still discards the backlog for that peer.
var errNoOutboundPath = fmt.Errorf("%w: no usable outbound path", ErrPeerUnavailable)

func (p *IPPort) drain(peer PeerID, q *ipQueue) {
	n := p.node
	for {
		p.mu.Lock()
		if p.queues[peer] != q {
			p.mu.Unlock()
			return
		}
		if len(q.packets) == 0 {
			delete(p.queues, peer)
			p.mu.Unlock()
			return
		}
		b := q.packets[0]
		packetCtx, stop := context.WithCancelCause(n.ctx)
		q.current = ipSubmission{outboundPacket: b, stop: stop}
		q.packets[0] = nil
		q.packets = q.packets[1:]
		p.stats.Queued--
		p.mu.Unlock()
		session, err := p.transmitIP(packetCtx, peer, q)
		p.mu.Lock()
		cause := context.Cause(packetCtx)
		stop(nil)
		q.current = ipSubmission{}
		if err == nil {
			p.stats.SentPackets++
			p.stats.SentBytes += uint64(len(b.data))
			if b.pinAfterSend && !p.closed {
				p.rememberFlowLocked(packetFlow(b.innerPacket, b.data), peer, time.Now())
			}
		} else {
			if cause != nil {
				err = cause
			}
			p.stats.RejectedOutbound++
			p.stats.LastDrop = err.Error()
			if errors.Is(err, ErrFirewallDenied) {
				p.deniedOutbound.Add(1)
			}
			keepQueued := errors.Is(err, ErrFirewallDenied) || errors.Is(err, ErrHopLimitExceeded) || errors.Is(err, errNoOutboundPath) ||
				errors.Is(err, ErrAddressUnauthorized) || errors.Is(err, ErrPacketTooLarge) ||
				session != nil && errors.Is(err, ErrPathPolicy)
			if !keepQueued && cause == nil && p.queues[peer] == q {
				p.stats.RejectedOutbound += uint64(p.discardQueueLocked(peer, err))
			}
		}
		p.mu.Unlock()
		if observe := p.opts.ObserveTransmit; observe != nil {
			result := TransmitResult{Peer: peer, Source: b.source, Destination: b.destination, Err: err}
			if session != nil {
				result.Transport = session.kind
				result.Endpoint = session.remoteEndpoint()
				result.Circuit = slices.Clone(session.path)
			}
			observe(result)
		}
	}
}

// transmitIP keeps the selected end-to-end peer through dialing and shaping.
// It returns the session used for submission, including on a transport error.
func (p *IPPort) transmitIP(ctx context.Context, peer PeerID, q *ipQueue) (*session, error) {
	n := p.node
	packet := q.current.outboundPacket
	s, err := n.outboundSession(peer, q, false)
	if err == errNoOutboundPath {
		cfg := n.policy.Load()
		_, group, _ := cfg.groupRecipients(packet.destination)
		var slots chan struct{}
		if group || cfg.cluster.InAnycastPool(packet.destination) {
			slots = n.sharedAddressDialSlots
		}
		if err := n.connectPeer(ctx, peer, slots); err != nil {
			return nil, err
		}
		s, err = n.outboundSession(peer, q, false)
	}
	if err != nil {
		return s, err
	}
	if _, err := n.shaper.schedule(ctx, PeerID{}, len(packet.data)); err != nil {
		return nil, err
	}
	s, err = n.outboundSession(peer, q, true)
	if err != nil {
		return s, err
	}
	if p.opts.CountRelayHops && len(s.path) > 2 {
		// Group recipients share the same packet buffer across queues.
		if _, group, _ := n.policy.Load().groupRecipients(packet.destination); !group {
			if err := p.applyRelayHops(ctx, s, packet); err != nil {
				return s, err
			}
		}
	}
	err = s.sendIP(ctx, packet)
	if err != nil {
		// A concurrent withdrawal can also surface as a stream or socket error.
		if reason := s.checkIPSubmission(ctx, packet, false); reason != nil {
			return s, reason
		}
	}
	return s, err
}

// Only the final selection before submission records the general-purpose path.
func (n *Node) outboundSession(peer PeerID, q *ipQueue, submitting bool) (*session, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.peerPathModeLocked(peer) == Blocked {
		return nil, ErrPathPolicy
	}
	paths := n.peers[peer]
	preferred := n.preferredSessionLocked(paths, false, nil)
	if hold := n.conflicts[peer]; !hold.confirmedAt.IsZero() && (preferred == nil && !hold.selected || !q.bindInstance(hold.keep)) {
		return nil, ErrInstanceConflict
	}
	packet := &q.current
	if preferred == nil {
		if !packet.authorizedBy(n, n.id, peer) {
			return nil, ErrAddressUnauthorized
		}
		return nil, errNoOutboundPath
	}
	if !q.bindInstance(preferred.instance) {
		return nil, ErrInstanceConflict
	}
	s := preferred
	if !packet.authorizedOn(n, s.localIdentity, s.remoteIdentity) {
		s = n.preferredSessionLocked(paths, false, &packet.innerPacket)
		if s == nil {
			return nil, ErrAddressUnauthorized
		}
	}
	if len(packet.data) > s.remoteIPLimit {
		return s, ErrPacketTooLarge
	}
	if !s.firewallAllowsLocked(packet.innerPacket, packet.data, false, false) {
		return s, ErrFirewallDenied
	}
	if submitting {
		s.lastTraffic = time.Now()
		if s == preferred {
			paths.active = s
		}
	}
	packet.path = s
	return s, nil
}

func (s *session) checkIPSubmission(ctx context.Context, packet *outboundPacket, commit bool) error {
	n := s.n
	n.mu.Lock()
	defer n.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if !n.usableLocked(s) {
		if !s.transportAllowedLocked() || len(s.path) > 0 && !n.circuitAllowedLocked(s.path) {
			return ErrPathPolicy
		}
		if !packet.authorizedBy(n, n.id, s.peer) {
			return ErrAddressUnauthorized
		}
		return errNoOutboundPath
	}
	if !packet.authorizedOn(n, s.localIdentity, s.remoteIdentity) {
		return ErrAddressUnauthorized
	}
	if !s.firewallAllowsLocked(packet.innerPacket, packet.data, false, commit) {
		return ErrFirewallDenied
	}
	return nil
}

func (s *session) sendIP(ctx context.Context, packet *outboundPacket) error {
	if s.q != nil {
		// An oversized packet will use the stream. Commit only on that path,
		// particularly for a reset that consumes a TCP return allowance.
		if limit := s.budget.Load(); limit <= 0 || int64(len(packet.data)) <= limit {
			if err := s.checkIPSubmission(ctx, packet, true); err != nil {
				return err
			}
			err := s.q.SendDatagram(packet.data)
			if err == nil {
				return nil
			}
			size, ok := errors.AsType[*quic.DatagramTooLargeError](err)
			if !ok {
				return err
			}
			s.budget.Store(size.MaxDatagramPayloadSize)
		}
		s.overflow.Add(1)
	}
	s.dataMu.Lock()
	defer s.dataMu.Unlock()
	if s.data == nil {
		openCtx, cancel := context.WithTimeout(ctx, s.n.o.DialTimeout)
		c, err := s.open(openCtx)
		cancel()
		if err != nil {
			return err
		}
		if err = c.SetWriteDeadline(time.Now().Add(s.n.o.DialTimeout)); err == nil {
			_, err = c.Write([]byte{opIP})
		}
		if err != nil {
			c.Close()
			return err
		}
		s.data = c
	}
	if err := s.checkIPSubmission(ctx, packet, true); err != nil {
		return err
	}
	err := s.data.SetWriteDeadline(time.Now().Add(s.n.o.DialTimeout))
	if err == nil {
		err = writeFrame(s.data, packet.data)
	}
	if err != nil {
		s.data.Close()
		s.data = nil
	}
	return err
}

func (p *IPPort) revalidateQueues(expiredPeers map[PeerID]bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := p.node
	n.mu.Lock()
	defer n.mu.Unlock()
	for peer, q := range p.queues {
		p.reconcileQueueLocked(peer)
		if p.queues[peer] == nil {
			continue
		}
		if n.peerPathModeLocked(peer) == Blocked || expiredPeers[peer] && n.peers[peer] == nil {
			p.stats.RejectedOutbound += uint64(p.discardQueueLocked(peer, ErrPathPolicy))
			p.stats.LastDrop = ErrPathPolicy.Error()
			continue
		}
		unauthorized := func(packet *outboundPacket) bool {
			return !packet.authorizedBy(n, n.id, peer)
		}
		if current := &q.current; current.stop != nil {
			switch {
			case unauthorized(current.outboundPacket):
				current.stop(ErrAddressUnauthorized)
			case current.path != nil && !n.sessionAllowedLocked(current.path):
				current.stop(ErrPathPolicy)
			case current.path != nil && !current.path.firewallAllowsLocked(current.innerPacket, current.data, false, false):
				current.stop(ErrFirewallDenied)
			}
		}
		before := len(q.packets)
		q.packets = slices.DeleteFunc(q.packets, unauthorized)
		dropped := before - len(q.packets)
		p.stats.Queued -= dropped
		p.stats.RejectedOutbound += uint64(dropped)
		if dropped > 0 {
			p.stats.LastDrop = ErrAddressUnauthorized.Error()
		}
	}
}
