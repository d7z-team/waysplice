package waysplice

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sort"
	"time"
	"weak"

	"gopkg.d7z.net/waysplice/internal/cms"
	ippacket "gopkg.d7z.net/waysplice/internal/packet"
	"gopkg.d7z.net/waysplice/internal/protocol"
	"gopkg.d7z.net/waysplice/pki"
)

const (
	maxIntroductionEndpoints = 16
	introductionLifetime     = time.Minute
	introductionRefreshLead  = 10 * time.Second
	introductionClockSkew    = 5 * time.Second
)

type introduction struct {
	pki.Addresses   // Derived from the verified grant.
	Instance        InstanceID
	Endpoints       []Endpoint
	AnycastIPs      []netip.Addr
	MulticastGroups []netip.Addr
	RoutedPrefixes  []netip.Prefix
	Expires         time.Time
}

type learnedIntroduction struct {
	introduction
	record              []byte
	retryAfter          time.Time // Route selection cooldown after failed path establishment.
	authorizedUntil     time.Time
	grantHash, nodeHash [sha256.Size]byte
	firstSeen, lastSeen time.Time
}

func (intro *learnedIntroduction) active(mode PathMode, now time.Time) bool {
	return mode != Blocked && now.Before(intro.authorizedUntil)
}

type cachedIntroduction struct {
	introduction
	record     []byte
	wire       *introductionWire
	policy     weak.Pointer[topologyView]
	sampledAt  time.Time
	candidates []Endpoint // Includes observations omitted from the signed record for size.
}

func (n *Node) mayAdvertise(p *topologyView, c EndpointCandidate) bool {
	allow := n.o.Transport.AllowAdvertiseEndpoint
	return p.physicalEndpoint(c.Endpoint) && (allow == nil || allow(c))
}

// Keep configured endpoints ahead of listener addresses and optional observations.
func (n *Node) introductionEndpoints(p *topologyView, includeDynamic bool) ([]Endpoint, int, error) {
	if n.o.Transport.HideEndpoints {
		return nil, 0, nil
	}
	var endpoints []Endpoint
	seen := make(map[Endpoint]bool)
	add := func(c EndpointCandidate) {
		if !seen[c.Endpoint] && n.mayAdvertise(p, c) {
			seen[c.Endpoint] = true
			endpoints = append(endpoints, c.Endpoint)
		}
	}
	for _, ep := range n.o.Transport.AdvertiseEndpoints {
		add(EndpointCandidate{Endpoint: ep, Source: EndpointFromConfig})
	}
	for _, ep := range p.members[n.id].Endpoints {
		add(EndpointCandidate{Endpoint: ep, Source: EndpointFromTopology})
	}
	fixed := len(endpoints)
	if fixed > maxIntroductionEndpoints {
		return nil, 0, &SizeError{Object: "advertised endpoints", Actual: fixed, Limit: maxIntroductionEndpoints}
	}
	if !includeDynamic || fixed == maxIntroductionEndpoints {
		return endpoints, fixed, nil
	}
	for _, pc := range []net.PacketConn{n.o.Transport.UDP4, n.o.Transport.UDP6} {
		if pc != nil && len(endpoints) < maxIntroductionEndpoints {
			add(EndpointCandidate{Endpoint: Endpoint{"udp", addrPort(pc.LocalAddr())}, Source: EndpointFromListener})
		}
	}
	for _, l := range []net.Listener{n.o.Transport.TCP4, n.o.Transport.TCP6} {
		if l != nil && len(endpoints) < maxIntroductionEndpoints {
			add(EndpointCandidate{Endpoint: Endpoint{"tcp", addrPort(l.Addr())}, Source: EndpointFromListener})
		}
	}
	if len(endpoints) == maxIntroductionEndpoints {
		return endpoints, fixed, nil
	}
	type mapping struct {
		EndpointCandidate
		current bool
		changed time.Time
	}
	var observed []mapping
	n.mu.Lock()
	now := time.Now()
	for source, entry := range n.observations {
		if now.Before(entry.expires) {
			observed = append(observed, mapping{
				EndpointCandidate: EndpointCandidate{Endpoint{"udp", entry.endpoint}, EndpointFromObservation, source.peer},
				current:           !entry.registered.IsZero(),
				changed:           entry.changed,
			})
		}
	}
	n.mu.Unlock()
	slices.SortFunc(observed, func(a, b mapping) int {
		if a.current != b.current {
			if a.current {
				return -1
			}
			return 1
		}
		if order := b.changed.Compare(a.changed); order != 0 {
			return order
		}
		return a.Endpoint.Address.Compare(b.Endpoint.Address)
	})
	for _, c := range observed {
		if len(endpoints) == maxIntroductionEndpoints {
			break
		}
		add(c.EndpointCandidate)
	}
	return endpoints, fixed, nil
}

func (n *Node) buildIntroduction(p *topologyView, id pki.Identity, endpoints []Endpoint, expires time.Time) introduction {
	intro := introduction{Addresses: id.Addresses, Instance: n.instance, Endpoints: endpoints, Expires: expires.UTC()}
	if p.automatic {
		local := p.members[n.id]
		intro.AnycastIPs = local.authorizedVIPs(id)
		if p.multicast {
			intro.MulticastGroups = local.MulticastGroups
		}
	}
	seen := make(map[netip.Prefix]bool)
	for _, active := range p.members[n.id].RoutedPrefixes {
		for _, grant := range id.RoutedPrefixes {
			if !active.Overlaps(grant) {
				continue
			}
			prefix := active
			if grant.Bits() > active.Bits() {
				prefix = grant
			}
			if !seen[prefix] {
				seen[prefix] = true
				intro.RoutedPrefixes = append(intro.RoutedPrefixes, prefix)
			}
		}
	}
	return intro
}

// Keep the signed record for queries and policy reviews. Only local records
// have a session encoding, bound to the exact chains used when signing.
type introductionWire struct {
	direct, forward []byte
	nodes, grants   []*x509.Certificate
}

func (c cachedIntroduction) signedBy(cred *credentials) bool {
	// Each reload parses a fresh grant leaf, even for an identity-only change.
	return c.wire != nil && c.wire.grants[0] == cred.cmsSigner.Leaf
}

func (w *introductionWire) forSession(s *session) []byte {
	if slices.EqualFunc(w.nodes, s.localNode, (*x509.Certificate).Equal) &&
		slices.EqualFunc(w.grants, s.localGrant, (*x509.Certificate).Equal) {
		return w.direct
	}
	return w.forward
}

func (s *session) restoreIntroduction(wire []byte) (cms.Object, error) {
	return cms.Restore(wire, s.n.o.Auth.ClusterCA, s.state.PeerCertificates, s.remoteGrant)
}

func (i introduction) marshalBody() ([]byte, error) {
	m := protocol.Introduction{
		Instance: i.Instance[:], Expires: i.Expires.UnixNano(),
		Endpoints: make([]*protocol.Endpoint, 0, len(i.Endpoints)),
		Routes:    make([]*protocol.Prefix, 0, len(i.RoutedPrefixes)),
	}
	for _, ep := range i.Endpoints {
		var network protocol.Endpoint_Network
		switch ep.Network {
		case "udp":
			network = protocol.Endpoint_UDP
		case "tcp":
			network = protocol.Endpoint_TCP
		default:
			return nil, ErrPathPolicy
		}
		ip := ep.Address.Addr()
		m.Endpoints = append(m.Endpoints, &protocol.Endpoint{Network: network, Ip: ip.AsSlice(), Port: uint32(ep.Address.Port()), Zone: ip.Zone()})
	}
	for _, addr := range i.AnycastIPs {
		m.AnycastIps = append(m.AnycastIps, addr.AsSlice())
	}
	for _, addr := range i.MulticastGroups {
		m.MulticastGroups = append(m.MulticastGroups, addr.AsSlice())
	}
	for _, route := range i.RoutedPrefixes {
		m.Routes = append(m.Routes, &protocol.Prefix{Ip: route.Addr().AsSlice(), Bits: uint32(route.Bits())})
	}
	return m.MarshalVT()
}

func (i introduction) encodeCMS(network string, signer tls.Certificate, sign bool) (cms.Object, error) {
	body, err := i.marshalBody()
	if err != nil {
		return cms.Object{}, err
	}
	return cms.Encode(network, "introduction", body, signer, sign, introductionLimit(signer.Leaf))
}

func (n *Node) introductionEncodings(record cms.Object, cred *credentials) (*introductionWire, error) {
	object, err := record.WithoutClusterCA(n.o.Auth.ClusterCA)
	if err != nil {
		return nil, err
	}
	forward, err := object.Marshal()
	if err != nil {
		return nil, err
	}
	object.Certificates = nil
	direct, err := object.Marshal()
	if err != nil {
		return nil, err
	}
	return &introductionWire{direct: direct, forward: forward, nodes: cred.nodeChain, grants: cred.grantChain}, nil
}

func (n *Node) localIntroduction(p *topologyView) cachedIntroduction {
	if !n.ready(p) {
		return cachedIntroduction{}
	}
	now := time.Now()
	endpoints, fixed, err := n.introductionEndpoints(p, true)
	if err != nil {
		return cachedIntroduction{}
	}
	n.introMu.Lock()
	defer n.introMu.Unlock()
	if !n.ready(p) {
		return cachedIntroduction{}
	}
	cache := &n.introCache
	cred := n.cred.Load()
	signer := cred.cmsSigner
	policy := weak.Make(p)
	if cache.policy == policy && cache.signedBy(cred) {
		// Advertisement callbacks run outside the lock and can finish out of order.
		if cache.sampledAt.After(now) {
			return *cache
		}
		if now.Add(introductionRefreshLead).Before(cache.Expires) && slices.Equal(endpoints, cache.candidates) {
			cache.sampledAt = now
			return *cache
		}
	}
	// Hello acknowledges Expires, including multiple changes in one clock tick.
	expires := now.Add(introductionLifetime)
	if !expires.After(cache.Expires) && cache.Expires.Sub(expires) < introductionClockSkew {
		expires = cache.Expires.Add(time.Nanosecond)
	}
	intro := n.buildIntroduction(p, cred.identity, endpoints, expires)
	network := p.cluster.Network()
	record, err := intro.encodeCMS(network, signer, true)
	if errors.Is(err, pki.ErrDocumentTooLarge) && len(endpoints) > fixed {
		// The fixed prefix fits and the full list overflowed. Find how many
		// dynamic endpoints fit between them before invoking the signer again.
		count := sort.Search(len(endpoints)-fixed-1, func(i int) bool {
			intro.Endpoints = endpoints[:fixed+i+1]
			_, err := intro.encodeCMS(network, signer, false)
			return err != nil
		})
		intro.Endpoints = endpoints[:fixed+count]
		record, err = intro.encodeCMS(network, signer, true)
	}
	if err != nil {
		return cachedIntroduction{}
	}
	wire, err := n.introductionEncodings(record, cred)
	if err != nil {
		return cachedIntroduction{}
	}
	*cache = cachedIntroduction{introduction: intro, record: record.DER, wire: wire, policy: policy, sampledAt: now, candidates: endpoints}
	return *cache
}

func parseIntroduction(body []byte, p *topologyView, identity pki.Identity) (introduction, error) {
	// Only value types and interned netip zones outlive the borrowed message.
	var m protocol.Introduction
	if err := m.UnmarshalVTUnsafe(body); err != nil {
		return introduction{}, fmt.Errorf("decode introduction: %w", err)
	}
	if len(m.Instance) != len(InstanceID{}) || InstanceID(m.Instance) == (InstanceID{}) || len(m.Endpoints) > maxIntroductionEndpoints {
		return introduction{}, ErrPathPolicy
	}
	i := introduction{Addresses: identity.Addresses, Instance: InstanceID(m.Instance), Expires: time.Unix(0, m.Expires).UTC()}
	for _, ep := range m.Endpoints {
		ip, ok := netip.AddrFromSlice(ep.Ip)
		if !ok || ep.Port == 0 || ep.Port > 65535 || ep.Zone != "" && !ip.Is6() {
			return introduction{}, ErrPathPolicy
		}
		endpoint := Endpoint{Address: netip.AddrPortFrom(ip.WithZone(ep.Zone), uint16(ep.Port))}
		switch ep.Network {
		case protocol.Endpoint_UDP:
			endpoint.Network = "udp"
		case protocol.Endpoint_TCP:
			endpoint.Network = "tcp"
		default:
			return introduction{}, ErrPathPolicy
		}
		if !p.physicalEndpoint(endpoint) {
			return introduction{}, ErrPathPolicy
		}
		i.Endpoints = append(i.Endpoints, endpoint)
	}
	for _, b := range m.AnycastIps {
		ip, ok := netip.AddrFromSlice(b)
		if !ok || !p.cluster.ValidAnycast(ip) || !slices.Contains(identity.AnycastIPs, ip) {
			return introduction{}, ErrPathPolicy
		}
		i.AnycastIPs = append(i.AnycastIPs, ip)
	}
	for _, b := range m.MulticastGroups {
		ip, ok := netip.AddrFromSlice(b)
		if !ok || !ippacket.ValidMulticastGroup(ip) {
			return introduction{}, ErrPathPolicy
		}
		i.MulticastGroups = append(i.MulticastGroups, ip)
	}
	i.RoutedPrefixes = make([]netip.Prefix, 0, len(m.Routes))
	for _, r := range m.Routes {
		ip, ok := netip.AddrFromSlice(r.Ip)
		if !ok || ip.Is4In6() || r.Bits > uint32(ip.BitLen()) {
			return introduction{}, ErrPathPolicy
		}
		prefix := netip.PrefixFrom(ip, int(r.Bits))
		if prefix != prefix.Masked() || !identity.AllowsRoute(prefix) {
			return introduction{}, ErrPathPolicy
		}
		i.RoutedPrefixes = append(i.RoutedPrefixes, prefix)
	}
	return i, nil
}

func (n *Node) verifyIntroduction(ctx context.Context, p *topologyView, object cms.Object, request *query) (pki.Identity, learnedIntroduction, error) {
	record := object.DER
	body, chain, err := object.Verify(p.cluster.Network(), "introduction")
	if err != nil {
		return pki.Identity{}, learnedIntroduction{}, err
	}
	if limit := introductionLimit(chain[0]); len(record) > limit {
		return pki.Identity{}, learnedIntroduction{}, &SizeError{Object: "introduction", Actual: len(record), Limit: limit, Cause: pki.ErrDocumentTooLarge}
	}
	identity, nodeLeaf, until, err := n.authorizeObjectSigner(ctx, p, chain)
	if err != nil {
		return identity, learnedIntroduction{}, err
	}
	intro, err := parseIntroduction(body, p, identity)
	if err != nil {
		return identity, learnedIntroduction{}, err
	}
	now := time.Now()
	if !now.Before(intro.Expires) || intro.Expires.After(now.Add(introductionLifetime+introductionClockSkew)) {
		return identity, learnedIntroduction{}, ErrPathPolicy
	}
	if request != nil {
		if identity.ID != request.Visited[0] || request.Expires > intro.Expires.UnixNano() {
			return identity, learnedIntroduction{}, ErrPathPolicy
		}
		digest := request.digest(n.clusterFingerprint, record)
		if pki.VerifyLookup(chain[0], digest, request.wire.Signature) != nil {
			return identity, learnedIntroduction{}, ErrPathPolicy
		}
	}
	return identity, learnedIntroduction{
		introduction:    intro,
		record:          record,
		authorizedUntil: earlierDeadline(intro.Expires, until),
		grantHash:       sha256.Sum256(chain[0].Raw),
		nodeHash:        sha256.Sum256(nodeLeaf.Raw),
		firstSeen:       now,
		lastSeen:        now,
	}, nil
}

func (n *Node) learnIntroduction(ctx context.Context, object cms.Object, reply *query) (PeerID, learnedIntroduction, bool) {
	p := n.policy.Load()
	identity, intro, err := n.verifyIntroduction(ctx, p, object, nil)
	matches := func() bool {
		return reply == nil || intro.match(*reply, identity.ID, p.cluster.Contains(reply.IP)).IsValid()
	}
	if err != nil || !matches() {
		return identity.ID, learnedIntroduction{}, false
	}
	ok := n.cacheIntroduction(p, identity, &intro, reply != nil && reply.Target != nil)
	// A newer cached record can withdraw a route advertised by a delayed reply.
	if ok && !bytes.Equal(intro.record, object.DER) {
		ok = matches()
	}
	return identity.ID, intro, ok
}

// A live lookup can carry a different run to the dialer without replacing the
// cached binding. Only an authenticated session can settle that disagreement.
func (n *Node) cacheIntroduction(p *topologyView, identity pki.Identity, intro *learnedIntroduction, live bool) bool {
	peer := identity.ID
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.policy.Load() != p || n.peerPathOverrides[peer] == Blocked {
		return false
	}
	bound := n.deliveryTargetLocked(peer).instance
	if peer == n.id {
		bound = n.instance
	}
	if n.addressConflictLocked(identity) {
		n.recordObservationLocked(intro.observation(peer, "address conflict"), intro.RoutedPrefixes)
		return false
	}
	if bound != (InstanceID{}) && bound != intro.Instance {
		n.recordObservationLocked(intro.observation(peer, "instance mismatch"), intro.RoutedPrefixes)
		return false
	}
	if peer == n.id {
		return false
	}
	old := n.introductions.byPeer[peer]
	if time.Now().Before(old.authorizedUntil) {
		if old.Instance != intro.Instance {
			n.recordObservationLocked(intro.observation(peer, "different signed instance"), intro.RoutedPrefixes)
			return live
		}
		if old.Expires.After(intro.Expires) || old.Expires.Equal(intro.Expires) && !bytes.Equal(old.record, intro.record) {
			*intro = old
			return true
		}
	}
	changed := !slices.Equal(old.Endpoints, intro.Endpoints)
	if old.Instance == intro.Instance && old.grantHash == intro.grantHash && old.nodeHash == intro.nodeHash {
		intro.firstSeen = old.firstSeen
		if !changed {
			intro.retryAfter = old.retryAfter
		}
		if bytes.Equal(old.record, intro.record) {
			intro.lastSeen = old.lastSeen
		}
	}
	if changed {
		if paths := n.peers[peer]; paths != nil {
			paths.endpointsChanged(intro.lastSeen)
		}
		for _, ep := range old.Endpoints {
			if ep.Network == "udp" && n.deniedUDP[ep.Address].peer == peer && !slices.Contains(intro.Endpoints, ep) {
				delete(n.deniedUDP, ep.Address)
			}
		}
	}
	n.introductions.store(peer, *intro)
	return true
}

// All three indexes are protected by Node.mu. A physical endpoint may be
// shared, while a certified primary address has only one current owner.
type introductionIndex struct {
	byPeer     map[PeerID]learnedIntroduction
	byAddress  map[netip.Addr]PeerID
	byEndpoint map[Endpoint]map[PeerID]time.Time
}

func (idx *introductionIndex) store(peer PeerID, intro learnedIntroduction) {
	if old, ok := idx.byPeer[peer]; ok && (old.Addresses != intro.Addresses || !slices.Equal(old.Endpoints, intro.Endpoints)) {
		idx.remove(peer, old)
	}
	idx.byPeer[peer] = intro
	idx.byAddress[intro.IPv4] = peer
	idx.byAddress[intro.IPv6] = peer
	for _, ep := range intro.Endpoints {
		if idx.byEndpoint[ep] == nil {
			idx.byEndpoint[ep] = make(map[PeerID]time.Time)
		}
		idx.byEndpoint[ep][peer] = intro.authorizedUntil
	}
}

func (idx *introductionIndex) setRetry(peer PeerID, retry time.Time) {
	if intro, ok := idx.byPeer[peer]; ok && !intro.retryAfter.Equal(retry) {
		intro.retryAfter = retry
		idx.byPeer[peer] = intro
	}
}

func (idx *introductionIndex) applyReview(checked map[PeerID]learnedIntroduction) {
	for id, old := range idx.byPeer {
		next, ok := checked[id]
		if !ok || !bytes.Equal(old.record, next.record) ||
			idx.byAddress[old.IPv4] != id || idx.byAddress[old.IPv6] != id {
			idx.remove(id, old)
			continue
		}
		old.authorizedUntil = next.authorizedUntil
		idx.store(id, old)
	}
}

func (idx *introductionIndex) reset() {
	clear(idx.byPeer)
	clear(idx.byAddress)
	clear(idx.byEndpoint)
}

func (idx *introductionIndex) remove(peer PeerID, old learnedIntroduction) {
	delete(idx.byPeer, peer)
	for _, addr := range []netip.Addr{old.IPv4, old.IPv6} {
		if idx.byAddress[addr] == peer {
			delete(idx.byAddress, addr)
		}
	}
	for _, e := range old.Endpoints {
		delete(idx.byEndpoint[e], peer)
		if len(idx.byEndpoint[e]) == 0 {
			delete(idx.byEndpoint, e)
		}
	}
}
