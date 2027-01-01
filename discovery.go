package waysplice

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"time"

	"gopkg.d7z.net/waysplice/internal/protocol"
)

type hello struct {
	Observed     netip.AddrPort
	Record       []byte
	SeenRevision uint64
	Sequence     uint64
}

func (a hello) message() *protocol.Hello {
	return &protocol.Hello{
		SeenRevision: a.SeenRevision, Sequence: a.Sequence, Record: a.Record,
		ObservedIp: a.Observed.Addr().AsSlice(), ObservedPort: uint32(a.Observed.Port()),
	}
}

func parseHello(b []byte) (hello, bool) {
	var m protocol.Hello
	if len(b) > protocol.MaxControlFrame || m.UnmarshalVTUnsafe(b) != nil || m.Sequence == 0 {
		return hello{}, false
	}
	a := hello{SeenRevision: m.SeenRevision, Record: m.Record, Sequence: m.Sequence}
	if len(m.ObservedIp) > 0 || m.ObservedPort != 0 {
		ip, ok := netip.AddrFromSlice(m.ObservedIp)
		if !ok || ip.Is4In6() || m.ObservedPort == 0 || m.ObservedPort > 65535 {
			return hello{}, false
		}
		a.Observed = netip.AddrPortFrom(ip, uint16(m.ObservedPort))
	}
	return a, true
}

type observer struct {
	peer PeerID
	ipv6 bool
}

type observation struct {
	endpoint  netip.AddrPort
	expires   time.Time
	sessionID uint64 // Zero after the reporting session closes.
	changeSeq uint64
}

func (n *Node) newHello(s *session) hello {
	p := n.policy.Load()
	intro := n.localIntroduction(p)
	n.mu.Lock()
	s.helloSent++
	a := hello{Sequence: s.helloSent}
	if !n.memberOf(p) {
		n.mu.Unlock()
		return a
	}
	if s.q != nil {
		a.Observed = s.remoteEndpoint()
	}
	if d := n.introductions.byPeer[s.peer]; d.Instance == s.instance && d.active(n.peerPathOverrides[s.peer], time.Now()) {
		a.SeenRevision = d.Revision
	}
	send := intro.wire != nil && s.ackedRevision != intro.Revision
	if send {
		s.sentRevision = max(s.sentRevision, intro.Revision)
	}
	n.mu.Unlock()
	if send {
		a.Record = intro.wire.forSession(s)
	}
	return a
}

func (n *Node) exchangeHello(s *session) {
	a := n.newHello(s)
	start := time.Now()
	reply, err := s.request(s.ctx, protocol.Op_HELLO, a.message(), protocol.MaxControlFrame)
	if err != nil {
		s.recordControlResult(s.ctx, err)
		return
	}
	elapsed := time.Since(start)
	remote, ok := parseHello(reply)
	if !ok {
		return
	}
	n.mu.Lock()
	if a.Observed.IsValid() {
		if s.reportedEndpoint.IsValid() && a.Observed != s.reportedEndpoint && n.usableLocked(s) {
			n.peers[s.peer].pathMigrated(s, time.Now())
		}
		s.reportedEndpoint = a.Observed
	}
	if s.traffic.baseRTT == 0 {
		s.traffic.baseRTT = elapsed
	}
	n.mu.Unlock()
	n.receiveHello(s, remote)
}

func (n *Node) receiveHello(s *session, a hello) {
	p := n.policy.Load()
	if !n.memberOf(p) {
		return
	}
	// Requests and replies can arrive out of order on independent streams.
	// Signed revisions are ordered independently across all sessions.
	n.mu.Lock()
	newer := a.Sequence > s.helloReceived
	if newer {
		s.helloReceived = a.Sequence
		s.ackedRevision = a.SeenRevision
	}
	n.mu.Unlock()
	if len(a.Record) > 0 {
		record, err := s.restoreIntroduction(a.Record)
		if err == nil {
			identity, intro, err := n.verifyIntroduction(n.ctx, p, record, nil)
			if err == nil && identity.ID == s.peer && intro.Instance == s.instance {
				n.cacheIntroduction(p, identity, &intro, false)
			}
		}
	}
	if !newer || n.o.Transport.HideEndpoints || s.udpSessionID == 0 {
		return
	}
	candidate := EndpointCandidate{Endpoint{"udp", a.Observed}, EndpointFromObservation, s.peer}
	if !n.mayAdvertise(p, candidate) {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if a.Sequence != s.helloReceived || p != n.policy.Load() || !n.usableLocked(s) || s.failures > 0 {
		return
	}
	key := observer{s.peer, a.Observed.Addr().Is6()}
	mapping := n.observations[key]
	now := time.Now()
	unexpired := now.Before(mapping.expires)
	if now.Before(n.withdrawnIPv6[a.Observed.Addr()]) || unexpired && s.udpSessionID < mapping.sessionID {
		return
	}
	if mapping.endpoint != a.Observed || !unexpired {
		n.natSequence++
		mapping.endpoint, mapping.changeSeq = a.Observed, n.natSequence
	}
	mapping.sessionID, mapping.expires = s.udpSessionID, now.Add(introductionLifetime)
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
	if ctx.Err() != nil || !n.peerPathModeLocked(target).allowsDynamicDirect() || len(n.peers) == 0 {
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

	reply, advertised := n.lookupTarget(ctx, lookupQuery{Target: &target})
	if reply.object.DER != nil && ctx.Err() == nil {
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
	if _, mode := n.PeerPathPolicy(peer); !mode.allowsDynamicDirect() {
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
