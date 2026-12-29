package waysplice

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"time"

	"gopkg.d7z.net/waysplice/firewall"
	"gopkg.d7z.net/waysplice/internal/protocol"

	"github.com/quic-go/quic-go"
)

type ipSubmission struct {
	*outboundPacket
	cancel          context.CancelCauseFunc
	session         *session         // Selected under Node.mu, including while waiting for bandwidth.
	committedPolicy *firewall.Policy // Policy that already accounted for this packet.
}

// The next queued packet may establish a fresh path. An actual dial failure
// still discards the backlog for that peer.
var errNoOutboundPath = fmt.Errorf("%w: no usable outbound path", ErrPeerUnavailable)

func (p *IPPort) drainLane(peer PeerID, q *ipQueue, lane *ipLane) {
	n := p.node
	var timer *time.Timer
	ctx, cancel := context.WithCancelCause(n.ctx)
	defer func() { cancel(nil) }()
	for {
		p.mu.Lock()
		if p.queues[peer] != q || n.ctx.Err() != nil {
			p.mu.Unlock()
			return
		}
		if len(lane.packets) == 0 {
			*lane = ipLane{}
			if !q.lanes[0].running && !q.lanes[1].running {
				delete(p.queues, peer)
			}
			p.mu.Unlock()
			return
		}
		// Revocation can cancel one submission while the next packet is still allowed.
		if ctx.Err() != nil {
			ctx, cancel = context.WithCancelCause(n.ctx)
		}
		packet := lane.packets[0]
		route := lane.path
		lane.bytes -= len(packet.payload())
		lane.current = ipSubmission{outboundPacket: packet, cancel: cancel}
		lane.packets[0] = nil
		lane.packets = lane.packets[1:]
		p.stats.Queued--
		p.mu.Unlock()
		var delay time.Duration
		if packet.run != 0 {
			delay = time.Until(packet.releaseAt)
		}
		if delay > 0 {
			if timer == nil {
				timer = time.NewTimer(delay)
			} else {
				timer.Reset(delay)
			}
			select {
			case <-timer.C:
			case <-ctx.Done():
				timer.Stop()
			}
		}
		s, err := p.transmitIP(ctx, peer, q, &lane.current, route)
		p.mu.Lock()
		path := lane.current.session
		lane.current = ipSubmission{}
		if err == nil {
			p.stats.SentPackets++
			p.stats.SentBytes += uint64(len(packet.payload()))
			if packet.pinAfterSend && ctx.Err() == nil && p.queues[peer] == q {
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
				if s == nil || !n.recoverIPWrite(s) {
					p.discardQueueLocked(peer, err)
				}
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

// A stream can stall while independent Ping requests still succeed. Leave
// the committed packet behind and let the next packet reopen the stream once
// or use a healthy path with the same firewall binding.
func (n *Node) recoverIPWrite(s *session) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	if !n.usableLocked(s) {
		return true
	}
	now := time.Now()
	reopen := !s.traffic.writeFailed || !now.Before(s.traffic.retryAfter)
	s.traffic.writeFailed = true
	paths := n.peers[s.peer]
	s.degradeIPLocked(paths, now)
	return reopen || paths.active != s && paths.active.healthy() && paths.active.sharesBinding(s)
}

// transmitIP keeps the selected end-to-end peer through dialing and shaping.
// It returns the session used for submission, including on a transport error.
func (p *IPPort) transmitIP(ctx context.Context, peer PeerID, q *ipQueue, tx *ipSubmission, route *session) (*session, error) {
	n := p.node
	s, err := n.outboundSession(peer, q, tx, route, false)
	if err == errNoOutboundPath {
		cfg := n.policy.Load()
		var slots chan struct{}
		if cfg.isGroup(tx.destination) || cfg.cluster.InAnycastPool(tx.destination) {
			slots = n.sharedAddressDialSlots
		}
		if err := n.connectPeer(ctx, peer, slots); err != nil {
			return nil, err
		}
		s, err = n.outboundSession(peer, q, tx, route, false)
	}
	if err != nil {
		return s, err
	}
	if _, err := n.shaper.schedule(ctx, PeerID{}, len(tx.payload())); err != nil {
		return nil, err
	}
	s, err = n.outboundSession(peer, q, tx, route, true)
	if err != nil {
		return s, err
	}
	// Group recipients share the same packet across queues.
	if p.opts.CountRelayHops && len(s.path) > 2 && !n.policy.Load().isGroup(tx.destination) {
		err = p.applyRelayHops(ctx, tx)
	}
	if err == nil {
		err = tx.send(ctx)
	}
	s.finishIPWrite(tx.outboundPacket, err)
	if err != nil {
		// A concurrent withdrawal can also surface as a stream or socket error.
		if reason := tx.check(ctx, false); reason != nil {
			return s, reason
		}
	}
	return s, err
}

// A packet-specific authorization fallback must not become the general preference.
func (n *Node) outboundSession(peer PeerID, q *ipQueue, tx *ipSubmission, route *session, submitting bool) (*session, error) {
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
	if preferred == nil {
		if !tx.authorizedBy(n, n.id, peer) {
			return nil, ErrAddressUnauthorized
		}
		return nil, errNoOutboundPath
	}
	if !q.bindInstance(preferred.instance) {
		return nil, ErrInstanceConflict
	}
	s := preferred
	if paths.isSecondary(route) && route.healthy() && route.sharesBinding(preferred) &&
		len(tx.payload()) <= route.remoteIPLimit && n.usableLocked(route) {
		s = route
	}
	if !tx.authorizedOn(n, s.localIdentity, s.remoteIdentity) {
		s = n.preferredSessionLocked(paths, false, &tx.innerPacket)
		if s == nil {
			return nil, ErrAddressUnauthorized
		}
	}
	if len(tx.payload()) > s.remoteIPLimit {
		return s, ErrPacketTooLarge
	}
	tx.session = s
	if !tx.firewallAllowsLocked(false) {
		return s, ErrFirewallDenied
	}
	if submitting {
		now := time.Now()
		s.recordIPTrafficLocked(now)
		s.traffic.writeStarted = now
	}
	return s, nil
}

func (tx *ipSubmission) firewallAllowsLocked(commit bool) bool {
	n := tx.session.n
	// QUIC can reject a datagram even within the cached budget. Its stream
	// fallback shares this packet's return allowance until the policy changes.
	if tx.committedPolicy == n.firewall {
		return true
	}
	group := n.policy.Load().isGroup(tx.destination)
	if n.port == nil || !n.port.tracker.Allow(n.firewall, &tx.session.firewallPeer, tx.payload(), false, group, commit, time.Now()) {
		return false
	}
	if commit {
		tx.committedPolicy = n.firewall
	}
	return true
}

func (tx *ipSubmission) check(ctx context.Context, commit bool) error {
	s := tx.session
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
		if !tx.authorizedBy(n, n.id, s.peer) {
			return ErrAddressUnauthorized
		}
		return errNoOutboundPath
	}
	if !tx.authorizedOn(n, s.localIdentity, s.remoteIdentity) {
		return ErrAddressUnauthorized
	}
	if !tx.firewallAllowsLocked(commit) {
		return ErrFirewallDenied
	}
	return nil
}

func (tx *ipSubmission) send(ctx context.Context) error {
	s := tx.session
	frame := tx.frame[protocol.StripeHeaderSize:]
	stream, op := &s.ipStream, protocol.Op_IP
	if tx.run != 0 {
		frame = tx.frame
		header := frame[protocol.HeaderSize:]
		binary.BigEndian.PutUint64(header, tx.run)
		binary.BigEndian.PutUint32(header[8:], tx.sequence)
		stream, op = &s.stripedStream, protocol.Op_STRIPED_IP
	}
	if s.q != nil {
		data := tx.payload()
		if tx.run != 0 {
			data = frame[protocol.HeaderSize-1:]
			data[0] = byte(op)
		}
		if limit := s.budget.Load(); limit <= 0 || int64(len(data)) <= limit {
			if err := tx.check(ctx, true); err != nil {
				return err
			}
			err := s.q.SendDatagram(data)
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
	if tx.run != 0 {
		binary.BigEndian.PutUint32(frame, uint32(len(frame)-protocol.HeaderSize))
	}
	s.ipStreamMu.Lock()
	defer s.ipStreamMu.Unlock()
	if *stream == nil {
		openCtx, cancel := context.WithTimeout(ctx, s.n.o.DialTimeout)
		c, err := s.open(openCtx)
		cancel()
		if err != nil {
			return err
		}
		if err = c.SetWriteDeadline(time.Now().Add(s.n.o.DialTimeout)); err == nil {
			err = protocol.WriteExact(c, []byte{byte(op)})
		}
		if err != nil {
			c.Close()
			return err
		}
		*stream = c
	}
	if err := tx.check(ctx, true); err != nil {
		return err
	}
	err := (*stream).SetWriteDeadline(time.Now().Add(s.n.o.DialTimeout))
	if err == nil {
		err = protocol.WriteExact(*stream, frame)
	}
	if err != nil {
		(*stream).Close()
		*stream = nil
	}
	return err
}
