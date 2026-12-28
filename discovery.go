package waysplice

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"time"
)

type advert struct {
	Observed netip.AddrPort
	Record   []byte
	Seen     int64
}

type observer struct {
	peer PeerID
	ipv6 bool
}

type observation struct {
	endpoint         netip.AddrPort
	changed, expires time.Time
	registered       time.Time
}

func (n *Node) advert(s *session) advert {
	p := n.policy.Load()
	var a advert
	if s.q != nil {
		a.Observed = s.remoteEndpoint()
	}
	if !n.memberOf(p) {
		return a
	}
	now := time.Now()
	n.mu.Lock()
	if d := n.introductions.byPeer[s.peer]; now.Before(d.authorizedUntil) {
		a.Seen = d.Expires.UnixNano()
	}
	n.mu.Unlock()
	intro := n.localIntroduction(p)
	if intro.wire != nil && s.acknowledgedIntro.Load() != intro.Expires.UnixNano() {
		a.Record = intro.wire.forSession(s)
	}
	return a
}

func (n *Node) exchangeAdvert(s *session) {
	a := n.advert(s)
	reply, err := s.request(s.ctx, opHello, a.frame(), maxControlFrame)
	remote, ok := parseAdvert(reply)
	if err != nil || !ok {
		return
	}
	n.receiveAdvert(s, remote)
	if !a.Observed.IsValid() {
		return
	}
	n.mu.Lock()
	if s.reportedEndpoint.IsValid() && a.Observed != s.reportedEndpoint && n.usableLocked(s) {
		n.peers[s.peer].endpointsChanged(time.Now())
	}
	s.reportedEndpoint = a.Observed
	n.mu.Unlock()
}

func (n *Node) receiveAdvert(s *session, a advert) {
	p := n.policy.Load()
	if !n.memberOf(p) {
		return
	}
	s.acknowledgedIntro.Store(a.Seen)
	if len(a.Record) > 0 {
		record, err := s.restoreIntroduction(a.Record)
		if err == nil {
			n.learnIntroduction(n.ctx, record, nil)
		}
	}
	if n.o.Transport.HideEndpoints || s.q == nil || !n.mayAdvertise(p, EndpointCandidate{Endpoint{"udp", a.Observed}, EndpointFromObservation, s.peer}) {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if p != n.policy.Load() || !n.usableLocked(s) || s.failures > 0 {
		return
	}
	key := observer{s.peer, a.Observed.Addr().Is6()}
	mapping := n.observations[key]
	now := time.Now()
	if now.Before(mapping.expires) && s.registeredAt.Before(mapping.registered) {
		return
	}
	if mapping.endpoint != a.Observed || !now.Before(mapping.expires) {
		mapping.endpoint, mapping.changed = a.Observed, now
	}
	mapping.registered, mapping.expires = s.registeredAt, now.Add(introductionLifetime)
	n.observations[key] = mapping
}

type rendezvousResult struct {
	answered              bool
	advertised, endpoints []Endpoint
}

type rendezvousCall struct {
	done   chan struct{}
	result rendezvousResult
}

func (n *Node) rendezvous(ctx context.Context, target PeerID) rendezvousResult {
	n.mu.Lock()
	if ctx.Err() != nil || !n.peerPathModeLocked(target).allowsDirect() || len(n.peers) == 0 {
		n.mu.Unlock()
		return rendezvousResult{}
	}
	if call := n.rendezvousCalls[target]; call != nil {
		n.mu.Unlock()
		select {
		case <-call.done:
			return call.result
		case <-ctx.Done():
			return rendezvousResult{}
		}
	}
	call := &rendezvousCall{done: make(chan struct{})}
	n.rendezvousCalls[target] = call
	n.mu.Unlock()

	reply, advertised := n.lookupTarget(ctx, query{Target: &target})
	if reply.record != nil && ctx.Err() == nil {
		eps := n.punch(target, reply.endpoints)
		call.result = rendezvousResult{answered: true, advertised: advertised, endpoints: eps}
	}
	n.mu.Lock()
	delete(n.rendezvousCalls, target)
	close(call.done)
	n.mu.Unlock()
	return call.result
}

func (n *Node) needsRendezvousRefresh(peer PeerID, round rendezvousResult) bool {
	if n.o.Transport.HideEndpoints || len(n.transports) == 0 {
		return false
	}
	for _, ep := range n.localIntroduction(n.policy.Load()).Endpoints {
		if ep.Network != "udp" || slices.Contains(round.advertised, ep) {
			continue
		}
		for _, candidate := range round.endpoints {
			if candidate.Address.Addr().Is6() == ep.Address.Addr().Is6() && n.outboundUDP(candidate) != nil {
				return n.preferredSession(peer, true) == nil
			}
		}
	}
	return false
}

// outboundUDP selects a usable socket for an active UDP rendezvous candidate.
func (n *Node) outboundUDP(ep Endpoint) *udpTransport {
	transport := n.transports[ep.Address.Addr().Is6()]
	if ep.Network != "udp" || transport == nil || !n.allowOutbound(ep) || !n.endpointAllowed("udp", ep.Address, false) {
		return nil
	}
	return transport
}

func (n *Node) punch(peer PeerID, learned []Endpoint) []Endpoint {
	if _, mode := n.PeerPathPolicy(peer); !mode.allowsDirect() {
		return nil
	}
	eps := n.contactEndpoints(peer, learned)
	for _, ep := range eps {
		if transport := n.outboundUDP(ep); transport != nil {
			_, _ = transport.WriteTo([]byte{0}, net.UDPAddrFromAddrPort(ep.Address))
		}
	}
	return eps
}
