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

func (p *IPPort) drainPeerQueue(peer PeerID, q *ipQueue) {
	n := p.node
	ctx, cancel := context.WithCancelCause(n.ctx)
	defer func() { cancel(nil) }()
	for {
		p.mu.Lock()
		if p.queues[peer] != q || n.ctx.Err() != nil {
			p.mu.Unlock()
			return
		}
		if len(q.packets) == 0 {
			delete(p.queues, peer)
			p.mu.Unlock()
			return
		}
		// Revocation can cancel one submission while the next packet is still allowed.
		if ctx.Err() != nil {
			ctx, cancel = context.WithCancelCause(n.ctx)
		}
		packet := q.packets[0]
		q.current = ipSubmission{outboundPacket: packet, cancel: cancel}
		q.packets[0] = nil
		q.packets = q.packets[1:]
		p.stats.Queued--
		p.mu.Unlock()
		s, err := p.transmitIP(ctx, peer, q)
		p.mu.Lock()
		path := q.current.path
		q.current = ipSubmission{}
		if err == nil {
			p.stats.SentPackets++
			p.stats.SentBytes += uint64(len(packet.payload()))
			if packet.pinAfterSend && !p.closed {
				p.rememberFlowLocked(packetFlow(packet.innerPacket, packet.payload()), peer, time.Now())
			}
		} else {
			cause := context.Cause(ctx)
			if cause != nil {
				err = cause
			}
			p.rejectOutboundLocked(err, 1)
			switch {
			case errors.Is(err, ErrFirewallDenied):
				if path != nil && path.firewallPeer.Forwards(packet.source, false) {
					p.deniedForward.Add(1)
				} else {
					p.deniedOutbound.Add(1)
				}
			case errors.Is(err, ErrHopLimitExceeded), errors.Is(err, errNoOutboundPath),
				errors.Is(err, ErrAddressUnauthorized), errors.Is(err, ErrPacketTooLarge),
				s != nil && errors.Is(err, ErrPathPolicy):
				// The next packet may use a different address or path.
			case cause == nil && p.queues[peer] == q:
				p.discardQueueLocked(peer, err)
			}
		}
		p.mu.Unlock()
		if observe := p.opts.ObserveTransmit; observe != nil {
			result := TransmitResult{Peer: peer, Source: packet.source, Destination: packet.destination, Err: err}
			if s != nil {
				result.Transport = s.kind
				result.Endpoint = s.remoteEndpoint()
				result.Circuit = slices.Clone(s.path)
			}
			observe(result)
		}
		packet.release()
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
		var slots chan struct{}
		if cfg.isGroup(packet.destination) || cfg.cluster.InAnycastPool(packet.destination) {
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
	if _, err := n.shaper.schedule(ctx, PeerID{}, len(packet.payload())); err != nil {
		return nil, err
	}
	s, err = n.outboundSession(peer, q, true)
	if err != nil {
		return s, err
	}
	// Group recipients share the same packet across queues.
	if p.opts.CountRelayHops && len(s.path) > 2 && !n.policy.Load().isGroup(packet.destination) {
		if err := p.applyRelayHops(ctx, s, packet); err != nil {
			return s, err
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

// A packet-specific authorization fallback must not become the general preference.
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
	if len(packet.payload()) > s.remoteIPLimit {
		return s, ErrPacketTooLarge
	}
	packet.path = s
	if !s.allowsOutboundLocked(packet.outboundPacket, false) {
		return s, ErrFirewallDenied
	}
	if submitting {
		s.recordIPTrafficLocked(time.Now())
		if s == preferred {
			paths.active = s
		}
	}
	return s, nil
}

func (s *session) allowsOutboundLocked(packet *outboundPacket, commit bool) bool {
	n := s.n
	group := n.policy.Load().isGroup(packet.destination)
	return n.port != nil && n.port.tracker.Allow(n.firewall, &s.firewallPeer, packet.payload(), false, group, commit, time.Now())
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
	if !s.allowsOutboundLocked(packet, commit) {
		return ErrFirewallDenied
	}
	return nil
}

func (s *session) sendIP(ctx context.Context, packet *outboundPacket) error {
	if s.q != nil {
		// An oversized packet will use the stream. Commit only on that path,
		// particularly for a reset that consumes a TCP return allowance.
		if limit := s.budget.Load(); limit <= 0 || int64(len(packet.payload())) <= limit {
			if err := s.checkIPSubmission(ctx, packet, true); err != nil {
				return err
			}
			err := s.q.SendDatagram(packet.payload())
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
	s.ipStreamMu.Lock()
	defer s.ipStreamMu.Unlock()
	if s.ipStream == nil {
		openCtx, cancel := context.WithTimeout(ctx, s.n.o.DialTimeout)
		c, err := s.open(openCtx)
		cancel()
		if err != nil {
			return err
		}
		if err = c.SetWriteDeadline(time.Now().Add(s.n.o.DialTimeout)); err == nil {
			err = writeExact(c, []byte{opIP})
		}
		if err != nil {
			c.Close()
			return err
		}
		s.ipStream = c
	}
	if err := s.checkIPSubmission(ctx, packet, true); err != nil {
		return err
	}
	err := s.ipStream.SetWriteDeadline(time.Now().Add(s.n.o.DialTimeout))
	if err == nil {
		err = writeExact(s.ipStream, packet.frame)
	}
	if err != nil {
		s.ipStream.Close()
		s.ipStream = nil
	}
	return err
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
		if current := &q.current; current.cancel != nil {
			switch {
			case !current.authorizedBy(n, n.id, peer):
				current.cancel(ErrAddressUnauthorized)
			case current.path != nil && !n.sessionAllowedLocked(current.path):
				current.cancel(ErrPathPolicy)
			case current.path != nil && !current.path.allowsOutboundLocked(current.outboundPacket, false):
				current.cancel(ErrFirewallDenied)
			}
		}
		before := len(q.packets)
		q.packets = slices.DeleteFunc(q.packets, func(packet *outboundPacket) bool {
			if packet.authorizedBy(n, n.id, peer) {
				return false
			}
			packet.release()
			return true
		})
		dropped := before - len(q.packets)
		p.stats.Queued -= dropped
		p.rejectOutboundLocked(ErrAddressUnauthorized, dropped)
	}
}
