package waysplice

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"gopkg.d7z.net/waysplice/internal/protocol"

	"github.com/quic-go/quic-go"
)

// The next queued packet may establish a fresh path. An actual dial failure
// still discards the backlog for that peer.
var errNoOutboundPath = fmt.Errorf("%w: no usable outbound path", ErrPeerUnavailable)

// QUIC SendDatagram cannot be canceled while its internal queue is full.
// Leave only the committed packet with the old worker. Its return must not
// discard the successor's backlog or refresh a superseded gateway binding.
func (p *IPPort) handoffQueue(peer PeerID) {
	p.mu.Lock()
	defer p.mu.Unlock()
	q := p.queues[peer]
	if q == nil || p.stalled[peer] != nil {
		return
	}
	n := p.node
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.state != running || n.port != p || q.current.committedPolicy == nil || q.current.session.failures == 0 {
		return
	}
	next := n.preferredSessionLocked(n.peers[peer], false, nil)
	if next == nil || next.failures != 0 || next.instance != q.instance {
		return
	}
	if p.stalled == nil {
		p.stalled = make(map[PeerID]*ipQueue)
	}
	p.stalled[peer] = q
	q.current.cancel(errNoOutboundPath)
	if len(q.packets) == 0 {
		delete(p.queues, peer)
		return
	}
	successor := &ipQueue{instance: q.instance, packets: q.packets, burstUntil: q.burstUntil}
	q.packets = nil
	p.queues[peer] = successor
	n.wg.Go(func() { p.drainPeerQueue(peer, successor) })
}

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
		path := q.current.session
		q.current = ipSubmission{}
		retired := len(p.stalled) > 0 && p.stalled[peer] == q
		if retired {
			delete(p.stalled, peer)
		}
		if err == nil {
			p.stats.SentPackets++
			p.stats.SentBytes += uint64(len(packet.payload()))
			if packet.pinAfterSend && p.queues[peer] == q {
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
		if retired {
			// A second switch may have waited for this peer's one stalled write.
			p.handoffQueue(peer)
		}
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
	reopen := !now.Before(s.ipRetryAfter)
	s.ipRetryAfter = now.Add(pathHoldDown)
	paths := n.peers[s.peer]
	if paths.active == s {
		pair := n.pathCandidatesLocked(paths, false, nil)
		paths.selectPath(pair.preferred(s), now, "failover")
	}
	return reopen || paths.active != s && paths.active.healthy() && paths.active.sharesBinding(s)
}

// transmitIP keeps the selected end-to-end peer through dialing and shaping.
// It returns the session used for submission, including on a transport error.
func (p *IPPort) transmitIP(ctx context.Context, peer PeerID, q *ipQueue) (*session, error) {
	n := p.node
	tx := &q.current
	s, err := n.outboundSession(peer, q, false)
	if err == errNoOutboundPath {
		cfg := n.policy.Load()
		var slots chan struct{}
		if cfg.isGroup(tx.destination) || cfg.cluster.InAnycastPool(tx.destination) {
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
	if _, err := n.shaper.schedule(ctx, PeerID{}, len(tx.payload())); err != nil {
		return nil, err
	}
	s, err = n.outboundSession(peer, q, true)
	if err != nil {
		return s, err
	}
	// Group recipients share the same packet across queues.
	if p.opts.CountRelayHops && len(s.path) > 2 && !n.policy.Load().isGroup(tx.destination) {
		if err := p.applyRelayHops(ctx, tx); err != nil {
			return s, err
		}
	}
	err = tx.send(ctx)
	if err != nil {
		// A concurrent withdrawal can also surface as a stream or socket error.
		if reason := tx.check(ctx, false); reason != nil {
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
	tx := &q.current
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
		s.recordIPTrafficLocked(time.Now())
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
	if s.q != nil {
		if limit := s.budget.Load(); limit <= 0 || int64(len(tx.payload())) <= limit {
			if err := tx.check(ctx, true); err != nil {
				return err
			}
			err := s.q.SendDatagram(tx.payload())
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
			err = protocol.WriteExact(c, []byte{byte(protocol.Op_IP)})
		}
		if err != nil {
			c.Close()
			return err
		}
		s.ipStream = c
	}
	if err := tx.check(ctx, true); err != nil {
		return err
	}
	err := s.ipStream.SetWriteDeadline(time.Now().Add(s.n.o.DialTimeout))
	if err == nil {
		err = protocol.WriteExact(s.ipStream, tx.frame)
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
			case current.session != nil && !n.sessionAllowedLocked(current.session):
				current.cancel(ErrPathPolicy)
			case current.session != nil && !current.firewallAllowsLocked(false):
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
