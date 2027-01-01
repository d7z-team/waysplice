package waysplice

import (
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"maps"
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

type introductionVersion struct {
	Instance InstanceID
	Revision uint64
}

func (v introductionVersion) atLeast(other introductionVersion) bool {
	return v.Instance == other.Instance && v.Revision >= other.Revision
}

type introduction struct {
	pki.Addresses // Derived from the verified grant.
	introductionVersion
	Endpoints       []Endpoint
	AnycastIPs      []netip.Addr
	MulticastGroups []netip.Addr
	RoutedPrefixes  []netip.Prefix
	Expires         time.Time
}

type cachedIntroduction struct {
	introduction
	record     []byte
	wire       *introductionWire
	policy     weak.Pointer[topologyView]
	sample     uint64
	candidates []Endpoint // Includes observations omitted from the signed record for size.
}

var globalIPv6 = netip.MustParsePrefix("2000::/3")

// UpdateUplinkIPv6 supplies the current public physical IPv6 source for
// wildcard listeners. Pass a zero address to withdraw the previous source.
// The host is responsible for route selection and address readiness.
func (n *Node) UpdateUplinkIPv6(ip netip.Addr) {
	if !globalIPv6.Contains(ip) {
		ip = netip.Addr{}
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.state == closed || n.uplinkIPv6 == ip {
		return
	}
	now := time.Now()
	if old := n.uplinkIPv6; old.IsValid() {
		if n.withdrawnIPv6 == nil {
			n.withdrawnIPv6 = make(map[netip.Addr]time.Time)
		}
		n.withdrawnIPv6[old] = now.Add(introductionLifetime)
		maps.DeleteFunc(n.observations, func(_ observer, o observation) bool { return o.endpoint.Addr() == old })
	}
	delete(n.withdrawnIPv6, ip)
	n.uplinkIPv6 = ip
	if n.state != running {
		return
	}
	if ip.IsValid() {
		n.wakeKeepaliveLocked(n.o.KeepalivePeers...)
		for _, paths := range n.peers {
			paths.resetDirectProbes()
			n.probeIPv6Locked(paths, now)
		}
	}
	select {
	case n.uplinkChanged <- struct{}{}:
	default:
	}
}

// AdvertisedEndpoints returns a copy of the last unexpired signed list.
// It never invokes transport callbacks or starts discovery.
func (n *Node) AdvertisedEndpoints() []Endpoint {
	n.introMu.Lock()
	defer n.introMu.Unlock()
	if !time.Now().Before(n.introCache.Expires) {
		return nil
	}
	return slices.Clone(n.introCache.Endpoints)
}

func (n *Node) mayAdvertise(p *topologyView, c EndpointCandidate) bool {
	allow := n.o.Transport.AllowAdvertiseEndpoint
	return p.physicalEndpoint(c.Endpoint) && (allow == nil || allow(c))
}

type observedEndpoint struct {
	peer PeerID
	observation
}

// A withdrawn uplink and the observations it invalidates must disappear together.
func (n *Node) dynamicEndpointSnapshot() (netip.Addr, []observedEndpoint) {
	var observed []observedEndpoint
	n.mu.Lock()
	uplink := n.uplinkIPv6
	now := time.Now()
	for source, entry := range n.observations {
		if now.Before(entry.expires) {
			observed = append(observed, observedEndpoint{source.peer, entry})
		}
	}
	n.mu.Unlock()

	slices.SortFunc(observed, func(a, b observedEndpoint) int {
		switch {
		case a.sessionID != 0 && b.sessionID == 0:
			return -1
		case a.sessionID == 0 && b.sessionID != 0:
			return 1
		case a.changeSeq != b.changeSeq:
			return cmp.Compare(b.changeSeq, a.changeSeq)
		}
		return a.endpoint.Compare(b.endpoint)
	})
	return uplink, observed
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
	var wildcard []Endpoint
	listener := func(network string, addr net.Addr, ipv6 bool) {
		ep := Endpoint{network, addrPort(addr)}
		// A wildcard net.UDPAddr can have a nil IP on a host-provided stack.
		ip := ep.Address.Addr()
		if ipv6 && ep.Address.Port() != 0 && (ip == netip.IPv6Unspecified() || !ip.IsValid()) {
			wildcard = append(wildcard, ep)
		} else if len(endpoints) < maxIntroductionEndpoints {
			add(EndpointCandidate{Endpoint: ep, Source: EndpointFromListener})
		}
	}
	for family, pc := range []net.PacketConn{n.o.Transport.UDP4, n.o.Transport.UDP6} {
		if pc != nil {
			listener("udp", pc.LocalAddr(), family == 1)
		}
	}
	for family, l := range []net.Listener{n.o.Transport.TCP4, n.o.Transport.TCP6} {
		if l != nil {
			listener("tcp", l.Addr(), family == 1)
		}
	}
	if len(endpoints) == maxIntroductionEndpoints {
		return endpoints, fixed, nil
	}
	uplink, observed := n.dynamicEndpointSnapshot()
	for _, ep := range wildcard {
		if !uplink.IsValid() || len(endpoints) == maxIntroductionEndpoints {
			break
		}
		ep.Address = netip.AddrPortFrom(uplink, ep.Address.Port())
		add(EndpointCandidate{Endpoint: ep, Source: EndpointFromUplink})
	}
	for _, c := range observed {
		if len(endpoints) == maxIntroductionEndpoints {
			break
		}
		add(EndpointCandidate{Endpoint{"udp", c.endpoint}, EndpointFromObservation, c.peer})
	}
	return endpoints, fixed, nil
}

func (n *Node) buildIntroduction(p *topologyView, id pki.Identity, endpoints []Endpoint, revision uint64, expires time.Time) introduction {
	intro := introduction{
		Addresses: id.Addresses, introductionVersion: introductionVersion{n.instance, revision},
		Endpoints: endpoints, Expires: expires.UTC(),
	}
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
	return c.wire != nil && (c.wire.grants[0] == cred.cmsSigner.Leaf || c.wire.matchesChains(cred.nodeChain, cred.grantChain))
}

func (w *introductionWire) matchesChains(nodes, grants []*x509.Certificate) bool {
	return slices.EqualFunc(w.nodes, nodes, (*x509.Certificate).Equal) &&
		slices.EqualFunc(w.grants, grants, (*x509.Certificate).Equal)
}

func (w *introductionWire) forSession(s *session) []byte {
	if w.matchesChains(s.localNode, s.localGrant) {
		return w.direct
	}
	return w.forward
}

func (s *session) restoreIntroduction(wire []byte) (cms.Object, error) {
	return cms.Restore(wire, s.n.o.Auth.ClusterCA, s.state.PeerCertificates, s.remoteGrant)
}

func (i introduction) marshalBody() ([]byte, error) {
	m := protocol.Introduction{
		Instance: i.Instance[:], Revision: i.Revision, Expires: i.Expires.UnixNano(),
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
	sample := n.introSample.Add(1)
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
	now := time.Now()
	// Advertisement callbacks run outside the lock and can finish out of order.
	if cache.sample > sample {
		if !now.Before(cache.Expires) {
			return cachedIntroduction{}
		}
		return *cache
	}
	cred := n.cred.Load()
	signer := cred.cmsSigner
	policy := weak.Make(p)
	expires := now.Add(introductionLifetime)
	reusable := cache.signedBy(cred) && now.Add(introductionRefreshLead).Before(cache.Expires) &&
		!cache.Expires.After(expires.Add(introductionClockSkew)) && slices.Equal(endpoints, cache.candidates)
	if reusable && cache.policy == policy {
		cache.sample = sample
		return *cache
	}
	intro := n.buildIntroduction(p, cred.identity, endpoints, cache.Revision+1, expires)
	// Policy reviews also replace the snapshot when our advertisement is unchanged.
	if reusable && slices.Equal(intro.RoutedPrefixes, cache.RoutedPrefixes) &&
		slices.Equal(intro.AnycastIPs, cache.AnycastIPs) && slices.Equal(intro.MulticastGroups, cache.MulticastGroups) {
		cache.sample, cache.policy = sample, policy
		return *cache
	}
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
	*cache = cachedIntroduction{introduction: intro, record: record.DER, wire: wire, policy: policy, sample: sample, candidates: endpoints}
	return *cache
}

func parseIntroduction(body []byte, p *topologyView, identity pki.Identity) (introduction, error) {
	// Only value types and interned netip zones outlive the borrowed message.
	var m protocol.Introduction
	if err := m.UnmarshalVTUnsafe(body); err != nil {
		return introduction{}, fmt.Errorf("decode introduction: %w", err)
	}
	if len(m.Instance) != len(InstanceID{}) || InstanceID(m.Instance) == (InstanceID{}) || m.Revision == 0 || len(m.Endpoints) > maxIntroductionEndpoints {
		return introduction{}, ErrPathPolicy
	}
	i := introduction{
		Addresses: identity.Addresses, introductionVersion: introductionVersion{InstanceID(m.Instance), m.Revision},
		Expires: time.Unix(0, m.Expires).UTC(),
	}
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

func (n *Node) verifyIntroduction(ctx context.Context, p *topologyView, object cms.Object, request *lookupQuery) (pki.Identity, learnedIntroduction, error) {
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
		n.discoveryTimeDrops.Add(1)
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
		signer:          introductionSigner{node: sha256.Sum256(nodeLeaf.Raw), grant: sha256.Sum256(chain[0].Raw)},
		firstSeen:       now,
		lastSeen:        now,
	}, nil
}
