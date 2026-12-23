package waysplice

import (
	"context"
	"net/netip"
)

const (
	maxPendingLookups = 8
	maxDiscoveryQueue = 64
)

type pendingLookup struct {
	cancel  context.CancelFunc
	packets []*outboundPacket
}

func (p *IPPort) queueForDiscoveryLocked(cfg *topologyView, packet *outboundPacket) error {
	addr := packet.destination
	n := p.node
	if !n.ready(cfg) {
		return ErrPathPolicy
	}
	q := p.pending[addr]
	if p.stats.Queued >= maxPortQueue || q == nil && len(p.pending) >= maxPendingLookups || q != nil && len(q.packets) >= maxDiscoveryQueue {
		p.stats.DiscoveryQueueDrops++
		p.rejectOutboundLocked(ErrQueueFull, 1)
		return ErrQueueFull
	}
	if q == nil {
		ctx, cancel := context.WithCancel(n.ctx)
		q = &pendingLookup{cancel: cancel}
		if p.pending == nil {
			p.pending = make(map[netip.Addr]*pendingLookup)
		}
		p.pending[addr] = q
		via := cfg.importRoute(addr).Via
		n.wg.Go(func() { p.discover(ctx, addr, via, q) })
	}
	q.packets = append(q.packets, packet)
	p.stats.Queued++
	return nil
}

func (p *IPPort) discover(ctx context.Context, addr, via netip.Addr, q *pendingLookup) {
	defer q.cancel()
	n := p.node
	var id PeerID
	var err error
	primary := n.Cluster().ValidPrimary(addr)
	if via.IsValid() {
		// Discover the configured gateway even when many other sites cover addr.
		_, err = n.awaitResolution(ctx, via, n.exchangeDeadline(ctx))
	} else if primary {
		id, err = n.resolvePrimary(ctx, addr)
	} else {
		// Look beyond a cached default or single VIP replica on a cold flow.
		_, err = n.RefreshIP(ctx, addr)
	}
	p.mu.Lock()
	if p.pending[addr] != q || ctx.Err() != nil {
		p.mu.Unlock()
		return
	}
	delete(p.pending, addr)
	p.stats.Queued -= len(q.packets)
	n.mu.Lock()
	if primary && err == nil && (id == n.id || n.ownerLocked(addr) != id) {
		err = ErrPeerUnavailable
	}
	cfg := n.policy.Load()
	var failures []TransmitResult
	for _, packet := range q.packets {
		failure := err
		if !primary {
			id, packet.pinAfterSend, _ = p.resolveGatewayLocked(packet.innerPacket, packet.payload(), true)
			if id != (PeerID{}) {
				failure = nil
			} else if failure == nil {
				failure = ErrPeerUnavailable
			}
		}
		if failure == nil {
			failure = p.checkSourceLocked(cfg, packet.source)
		}
		if failure != nil {
			p.rejectOutboundLocked(failure, 1)
		} else {
			failure = p.enqueuePeerLocked(cfg, id, packet)
			if failure == nil {
				continue
			}
			if failure != ErrQueueFull {
				p.rejectOutboundLocked(failure, 1)
			}
		}
		if p.opts.ObserveTransmit != nil {
			failures = append(failures, TransmitResult{Peer: id, Source: packet.source, Destination: addr, Err: failure})
		}
		packet.release()
	}
	n.mu.Unlock()
	p.mu.Unlock()
	for _, r := range failures {
		p.opts.ObserveTransmit(r)
	}
}
