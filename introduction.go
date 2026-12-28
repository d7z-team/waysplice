package waysplice

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sort"
	"time"
	"weak"

	"gopkg.d7z.net/waysplice/internal/cms"
	"gopkg.d7z.net/waysplice/internal/limits"
	ippacket "gopkg.d7z.net/waysplice/internal/packet"
	"gopkg.d7z.net/waysplice/pki"
)

const (
	maxIntroductionEndpoints = 16
	introductionLifetime     = time.Minute
	introductionRefreshLead  = 10 * time.Second
	introductionClockSkew    = 5 * time.Second
)

type introduction struct {
	pki.Addresses   `json:"-"`     // Derived from the verified grant.
	Instance        InstanceID     `json:"instance"`
	Endpoints       []Endpoint     `json:"endpoints"`
	AnycastIPs      []netip.Addr   `json:"anycastIPs,omitempty"`
	MulticastGroups []netip.Addr   `json:"multicastGroups,omitempty"`
	RoutedPrefixes  []netip.Prefix `json:"routedPrefixes,omitempty"`
	Expires         time.Time      `json:"expires"`
}

type learnedIntroduction struct {
	introduction
	record              signedIntroduction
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
	record     signedIntroduction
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
		return nil, 0, &limits.Error{Object: "advertised endpoints", Actual: fixed, Limit: maxIntroductionEndpoints}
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

type signedIntroduction []byte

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

func (s *session) restoreIntroduction(wire []byte) (signedIntroduction, error) {
	return cms.Restore(wire, s.n.o.Auth.ClusterCA, s.state.PeerCertificates, s.remoteGrant)
}

// A cached introduction must also fit when forwarded on the longest route.
func introductionLimit(leaf *x509.Certificate) int {
	return maxControlFrame - max(maxHelloHeader, maxPathBytes, maxQueryMetadata+pki.MaxSignatureSize(leaf.PublicKey))
}

func (n *Node) signIntroduction(value introduction, signer tls.Certificate) (signedIntroduction, error) {
	b, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	record, err := pki.SignObject(n.Cluster().Network(), "introduction", b, signer)
	if limit := introductionLimit(signer.Leaf); len(record) > limit {
		return nil, &limits.Error{Object: "introduction", Actual: len(record), Limit: limit, Cause: pki.ErrDocumentTooLarge}
	}
	return record, err
}

func (n *Node) checkControlCapacity(p *topologyView, cred *credentials) error {
	endpoints, _, err := n.introductionEndpoints(p, false)
	if err != nil {
		return err
	}
	// A future refresh can use all nine fractional digits of RFC 3339.
	expires := time.Unix(time.Now().Unix(), 999999999)
	intro := n.buildIntroduction(p, cred.identity, endpoints, expires)
	if err := n.checkIntroductionSize(p, cred.cmsSigner, intro); err != nil {
		return err
	}
	var challenge [circuitProbeSize - 8 + maxCircuitNodes*len(PeerID{})]byte
	return pki.CheckObjectSize(p.cluster.Network(), "circuit-probe", challenge[:], cred.cmsSigner, maxControlFrame)
}

func (n *Node) checkIntroductionSize(p *topologyView, signer tls.Certificate, intro introduction) error {
	body, err := json.Marshal(intro)
	if err != nil {
		return err
	}
	return pki.CheckObjectSize(p.cluster.Network(), "introduction", body, signer, introductionLimit(signer.Leaf))
}

func (n *Node) encodeIntroduction(record signedIntroduction, cred *credentials) (*introductionWire, error) {
	object, err := cms.WithoutClusterCA(record, n.o.Auth.ClusterCA)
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
	record, err := n.signIntroduction(intro, signer)
	if errors.Is(err, pki.ErrDocumentTooLarge) && len(endpoints) > fixed {
		// The fixed prefix fits and the full list overflowed. Find how many
		// dynamic endpoints fit between them before invoking the signer again.
		count := sort.Search(len(endpoints)-fixed-1, func(i int) bool {
			intro.Endpoints = endpoints[:fixed+i+1]
			return n.checkIntroductionSize(p, signer, intro) != nil
		})
		intro.Endpoints = endpoints[:fixed+count]
		record, err = n.signIntroduction(intro, signer)
	}
	if err != nil {
		return cachedIntroduction{}
	}
	wire, err := n.encodeIntroduction(record, cred)
	if err != nil {
		return cachedIntroduction{}
	}
	*cache = cachedIntroduction{introduction: intro, record: record, wire: wire, policy: policy, sampledAt: now, candidates: endpoints}
	return *cache
}

func (n *Node) verifyIntroduction(ctx context.Context, p *topologyView, record signedIntroduction, request *query) (pki.Identity, learnedIntroduction, error) {
	body, chain, err := pki.VerifyObjectSignature(record, p.cluster.Network(), "introduction")
	if err != nil {
		return pki.Identity{}, learnedIntroduction{}, err
	}
	if limit := introductionLimit(chain[0]); len(record) > limit {
		return pki.Identity{}, learnedIntroduction{}, &limits.Error{Object: "introduction", Actual: len(record), Limit: limit, Cause: pki.ErrDocumentTooLarge}
	}
	identity, nodeLeaf, until, err := n.authorizeObjectSigner(ctx, p, chain)
	if err != nil {
		return identity, learnedIntroduction{}, err
	}
	intro := introduction{Addresses: identity.Addresses}
	if err := json.Unmarshal(body, &intro); err != nil {
		return identity, learnedIntroduction{}, ErrPathPolicy
	}
	canonical, err := json.Marshal(intro)
	if err != nil || !bytes.Equal(body, canonical) {
		return identity, learnedIntroduction{}, ErrPathPolicy
	}
	now := time.Now()
	if intro.Instance == (InstanceID{}) || len(intro.Endpoints) > maxIntroductionEndpoints {
		return identity, learnedIntroduction{}, ErrPathPolicy
	}
	if !now.Before(intro.Expires) || intro.Expires.After(now.Add(introductionLifetime+introductionClockSkew)) {
		return identity, learnedIntroduction{}, ErrPathPolicy
	}
	if request != nil && (identity.ID != request.Visited[0] || request.Expires > intro.Expires.UnixNano() || pki.VerifyLookup(chain[0], request.digest(n.clusterFingerprint, record), request.Signature) != nil) {
		return identity, learnedIntroduction{}, ErrPathPolicy
	}
	for _, vip := range intro.AnycastIPs {
		if !p.cluster.ValidAnycast(vip) || !slices.Contains(identity.AnycastIPs, vip) {
			return identity, learnedIntroduction{}, ErrPathPolicy
		}
	}
	for _, group := range intro.MulticastGroups {
		if !ippacket.ValidMulticastGroup(group) {
			return identity, learnedIntroduction{}, ErrPathPolicy
		}
	}
	for _, prefix := range intro.RoutedPrefixes {
		if !identity.AllowsRoute(prefix) {
			return identity, learnedIntroduction{}, ErrPathPolicy
		}
	}
	for _, ep := range intro.Endpoints {
		if !p.physicalEndpoint(ep) {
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

func (n *Node) learnIntroduction(ctx context.Context, record signedIntroduction, reply *query) (PeerID, learnedIntroduction, bool) {
	p := n.policy.Load()
	identity, intro, err := n.verifyIntroduction(ctx, p, record, nil)
	if err != nil || reply != nil && !intro.match(*reply, identity.ID, p.cluster.Contains(reply.IP)).IsValid() {
		return identity.ID, learnedIntroduction{}, false
	}
	ok := n.cacheIntroduction(p, identity, &intro, reply != nil && reply.Target != nil)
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
