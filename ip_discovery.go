package waysplice

import (
	"context"
	"net/netip"
	"slices"
	"time"

	"gopkg.d7z.net/waysplice/pki"
)

// IPMatch identifies the owner of a primary address or a gateway advertising Prefix.
// Endpoints are optional physical connection hints. A peer with no advertised
// endpoints may be reached through an authorized circuit or an existing session.
// ValidUntil bounds the signed discovery information.
type IPMatch struct {
	// Addresses are the primary addresses proved by the signed grant.
	Addresses  pki.Addresses
	Peer       PeerID
	Prefix     netip.Prefix
	Endpoints  []Endpoint
	ValidUntil time.Time
}

type ipResolution struct {
	done     chan struct{}
	cancel   context.CancelFunc
	waiters  int
	deadline time.Time
	answered map[PeerID]bool
	err      error
}

func (n *Node) resolvePrimary(ctx context.Context, ip netip.Addr) (PeerID, error) {
	if err := ctx.Err(); err != nil {
		return PeerID{}, err
	}
	if id, ok := n.LookupPeer(ip); ok {
		return id, nil
	}
	if !n.Cluster().ValidPrimary(ip) {
		return PeerID{}, ErrPeerUnavailable
	}
	hits, err := n.ResolveIP(ctx, ip)
	if err != nil {
		return PeerID{}, err
	}
	id, ok := n.LookupPeer(ip)
	for _, hit := range hits {
		if ok && hit.Peer == id && (hit.Addresses.IPv4 == ip || hit.Addresses.IPv6 == ip) {
			return id, nil
		}
	}
	return PeerID{}, ErrPeerUnavailable
}

// ResolveIP looks up a primary address, an automatic VIP, or a downstream destination over
// existing neighbors. It returns current signed matches, most specific first.
// Any cache hit returns immediately, even if another gateway advertises a more
// specific prefix. Network results can also be partial. Discovery does not dial
// peers or authorize downstream traffic.
func (n *Node) ResolveIP(ctx context.Context, ip netip.Addr) ([]IPMatch, error) {
	return n.resolveIP(ctx, ip, false)
}

// RefreshIP queries existing neighbors for a downstream address or automatic VIP even
// when a cached route matches. It returns currently valid matches seen in the
// bounded search, most specific first, including this node's own advertisement.
// Neighbors may answer from their caches. Missing replies do not withdraw routes.
func (n *Node) RefreshIP(ctx context.Context, ip netip.Addr) ([]IPMatch, error) {
	return n.resolveIP(ctx, ip, true)
}

func (n *Node) resolveIP(ctx context.Context, ip netip.Addr, refresh bool) ([]IPMatch, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	n.mu.Lock()
	err := n.state.runningError()
	p := n.policy.Load()
	n.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if !n.ready(p) {
		return nil, ErrPathPolicy
	}
	if !p.discoveryAddress(ip) || refresh && p.cluster.Subnet(ip).IsValid() && !p.cluster.ValidAnycast(ip) {
		return nil, ErrInvalidPacketAddress
	}
	if !refresh {
		if hits := n.ipMatches(ip, nil); len(hits) > 0 {
			return hits, nil
		}
	}
	until := n.exchangeDeadline(ctx)
	for {
		round, err := n.awaitResolution(ctx, ip, until)
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if n.ctx.Err() != nil {
			return nil, ErrNodeClosed
		}
		if round == nil {
			return nil, err
		}
		var peers map[PeerID]bool
		if refresh {
			peers = round.answered
		}
		if hits := n.ipMatches(ip, peers); len(hits) > 0 {
			return hits, nil
		}
		// A later caller can use its remaining budget after a shorter shared round times out.
		if err == context.DeadlineExceeded && round.deadline.Before(until) && time.Now().Before(until) {
			continue
		}
		if err == nil {
			err = ErrPeerUnavailable
		}
		return nil, err
	}
}

func (n *Node) ipMatches(ip netip.Addr, peers map[PeerID]bool) []IPMatch {
	answers := n.cachedAnswers(query{IP: ip}, peers)
	out := make([]IPMatch, len(answers))
	for i, answer := range answers {
		out[i] = answer.match
		out[i].Endpoints = slices.Clone(answer.match.Endpoints)
	}
	slices.SortFunc(out, func(a, b IPMatch) int {
		if a.Prefix.Bits() != b.Prefix.Bits() {
			return b.Prefix.Bits() - a.Prefix.Bits()
		}
		return comparePeer(a.Peer, b.Peer)
	})
	return out
}

func (n *Node) awaitResolution(ctx context.Context, ip netip.Addr, until time.Time) (*ipResolution, error) {
	n.mu.Lock()
	if err := n.state.runningError(); err != nil {
		n.mu.Unlock()
		return nil, err
	}
	call := n.resolutions[ip]
	if call == nil {
		search, cancel := context.WithDeadline(n.ctx, until)
		call = &ipResolution{done: make(chan struct{}), cancel: cancel, deadline: until}
		n.resolutions[ip] = call
		n.wg.Go(func() {
			call.answered, _ = n.runLookup(search, query{IP: ip}, nil, nil)
			n.mu.Lock()
			call.err = search.Err()
			// Socket deadlines can wake the last branch before the context timer runs.
			if call.err == nil && !time.Now().Before(until) {
				call.err = context.DeadlineExceeded
			}
			if n.resolutions[ip] == call {
				delete(n.resolutions, ip)
			}
			close(call.done)
			n.mu.Unlock()
			cancel()
		})
	}
	call.waiters++
	n.mu.Unlock()
	select {
	case <-ctx.Done():
		n.mu.Lock()
		call.waiters--
		if call.waiters == 0 && n.resolutions[ip] == call {
			delete(n.resolutions, ip)
			call.cancel()
		}
		n.mu.Unlock()
		return nil, ctx.Err()
	case <-n.ctx.Done():
		return nil, ErrNodeClosed
	case <-call.done:
		return call, call.err
	}
}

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
