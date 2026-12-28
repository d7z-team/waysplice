package waysplice

import (
	"context"
	"crypto"
	"crypto/rand"
	"io"
	"net/netip"
	"slices"
	"sync"
	"time"

	"gopkg.d7z.net/waysplice/internal/cms"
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

type query struct {
	ID        [16]byte
	IP        netip.Addr
	Target    *PeerID // Peer sought by a rendezvous or a relay path query.
	Origin    []byte  // Transport encoding of the origin introduction.
	local     *introductionWire
	skip      PeerID // Origin-only first hop excluded from a second route search.
	via       PeerID // Origin-only first hop for a relay trial.
	Visited   []PeerID
	Route     bool // Request the live path to Target.
	Expires   int64
	Signature []byte
	Budget    time.Duration
}

type ipResolution struct {
	done     chan struct{}
	cancel   context.CancelFunc
	waiters  int
	deadline time.Time
	answered map[PeerID]bool
	err      error
}

const maxLookupAnswers = 64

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

func (p *topologyView) discoveryAddress(ip netip.Addr) bool {
	if ip.Zone() != "" || !isTunnelUnicast(ip) || p.cluster.InAnycastPool(ip) && (!p.automatic || !p.cluster.ValidAnycast(ip)) {
		return false
	}
	return ip != p.directedBroadcast
}

func (i introduction) match(q query, id PeerID, meshAddress bool) netip.Prefix {
	if q.Target != nil {
		if *q.Target != id {
			return netip.Prefix{}
		}
		return netip.PrefixFrom(i.IPv4, 32)
	}
	if q.IP == i.IPv4 || q.IP == i.IPv6 || slices.Contains(i.AnycastIPs, q.IP) {
		return netip.PrefixFrom(q.IP, q.IP.BitLen())
	}
	if meshAddress {
		return netip.Prefix{}
	}
	return longestPrefix(q.IP, i.RoutedPrefixes)
}

func longestPrefix(ip netip.Addr, prefixes []netip.Prefix) netip.Prefix {
	var best netip.Prefix
	for _, prefix := range prefixes {
		if prefix.Contains(ip) && prefix.Bits() > best.Bits() {
			best = prefix
		}
	}
	return best
}

type lookupAnswer struct {
	match IPMatch
	reply lookupReply
}

// A nil peer set accepts all matches. A refresh reads only records from
// peers that answered its round.
func (n *Node) cachedAnswers(q query, peers map[PeerID]bool) []lookupAnswer {
	// Live rendezvous requires a reply from the target itself.
	if q.Target != nil && *q.Target != n.id {
		return nil
	}
	p := n.policy.Load()
	primary := p.cluster.ValidPrimary(q.IP)
	reserved := p.cluster.Contains(q.IP)
	var local cachedIntroduction
	addresses := n.Addresses()
	localCandidate := q.Target != nil || q.IP == addresses.IPv4 || q.IP == addresses.IPv6 || slices.Contains(p.members[n.id].AnycastIPs, q.IP) || !reserved && len(p.members[n.id].RoutedPrefixes) > 0
	if localCandidate && (peers == nil || peers[n.id]) {
		local = n.localIntroduction(p)
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if !n.ready(p) {
		return nil
	}
	now := time.Now()
	var answers []lookupAnswer
	add := func(id PeerID, intro learnedIntroduction, wire *introductionWire) {
		if len(intro.record) == 0 || !intro.active(n.peerPathOverrides[id], now) {
			return
		}
		if prefix := intro.match(q, id, reserved); prefix.IsValid() {
			answers = append(answers, lookupAnswer{
				match: IPMatch{Peer: id, Prefix: prefix, Addresses: intro.Addresses, Endpoints: intro.Endpoints, ValidUntil: intro.authorizedUntil},
				reply: lookupReply{record: intro.record, local: wire},
			})
		}
	}
	cred := n.cred.Load()
	if local.signedBy(cred) {
		add(n.id, learnedIntroduction{introduction: local.introduction, record: local.record, authorizedUntil: earlierDeadline(cred.until, local.Expires)}, local.wire)
	}
	switch {
	case q.Target != nil:
		return answers
	case peers != nil:
		for id := range peers {
			if intro, ok := n.introductions.byPeer[id]; ok {
				add(id, intro, nil)
			}
		}
	case primary:
		if owner, ok := n.introductions.byAddress[q.IP]; ok {
			add(owner, n.introductions.byPeer[owner], nil)
		}
	default:
		for id, intro := range n.introductions.byPeer {
			add(id, intro, nil)
		}
	}
	return answers
}

const lookupLifetime = 30 * time.Second

func (n *Node) newQuery(intro *cachedIntroduction, q query) (query, error) {
	cred := n.cred.Load()
	if !intro.signedBy(cred) {
		return query{}, ErrPathPolicy
	}
	rand.Read(q.ID[:])
	q.Origin, q.local = intro.wire.forward, intro.wire
	q.Visited = []PeerID{n.id}
	q.Expires = min(intro.Expires.UnixNano(), time.Now().Add(lookupLifetime).UnixNano())
	sig, err := pki.SignLookup(cred.cmsSigner.PrivateKey.(crypto.Signer), q.digest(n.clusterFingerprint, intro.record))
	q.Signature = sig
	return q, err
}

// Rendezvous and circuit discovery both stop at the first verified target reply.
func (n *Node) lookupTarget(ctx context.Context, q query) (lookupReply, []Endpoint) {
	ctx, cancel := context.WithTimeout(ctx, n.o.DialTimeout)
	defer cancel()
	var answer lookupReply
	_, advertised := n.runLookup(ctx, q, nil, func(reply lookupReply) bool {
		answer = reply
		return false
	})
	return answer, advertised
}

type lookupReply struct {
	record    signedIntroduction
	local     *introductionWire
	path      []PeerID
	endpoints []Endpoint
}

func (n *Node) runLookup(ctx context.Context, q query, firstHop signedIntroduction, yield func(lookupReply) bool) (map[PeerID]bool, []Endpoint) {
	seen := make(map[PeerID]bool)
	if ctx.Err() != nil {
		return seen, nil
	}
	singleAnswer := q.Target != nil || n.Cluster().ValidPrimary(q.IP)
	send := func(id PeerID, reply lookupReply) bool {
		if seen[id] {
			return true
		}
		seen[id] = true
		return (yield == nil || yield(reply)) && !singleAnswer && len(seen) < maxLookupAnswers
	}
	// At the origin a fresh lookup must reach a neighbor, even when the
	// configured gateway has a cached introduction without its new route.
	origin := len(q.Visited) == 0
	var cachedPeers map[PeerID]bool
	if origin {
		cachedPeers = map[PeerID]bool{n.id: true}
	}
	for _, answer := range n.cachedAnswers(q, cachedPeers) {
		reply := answer.reply
		if q.Route {
			reply.path = q.Visited
		}
		if !send(answer.match.Peer, reply) {
			return seen, nil
		}
	}
	if ctx.Err() != nil || len(q.Visited) >= maxCircuitNodes {
		return seen, nil
	}
	neighbors := n.lookupNeighbors(q)
	if len(neighbors) == 0 {
		return seen, nil
	}
	var advertised []Endpoint
	if origin {
		// Sign only when there is a neighbor to ask.
		intro := n.localIntroduction(n.policy.Load())
		var err error
		q, err = n.newQuery(&intro, q)
		if err != nil {
			return seen, nil
		}
		advertised = intro.Endpoints
	} else if firstHop != nil {
		// Only the first hop may have used session credentials.
		wire, err := cms.Forward(firstHop, n.o.Auth.ClusterCA)
		if err != nil {
			return seen, nil
		}
		q.Origin = wire
	}
	n.queryNeighbors(ctx, q, neighbors, send)
	return seen, advertised
}

// Each branch streams bounded, individual CMS records so one large chain
// cannot crowd other gateways out of the same control frame.
func (n *Node) queryNeighbors(ctx context.Context, q query, neighbors []*session, send func(PeerID, lookupReply) bool) {
	ctx, cancel := context.WithDeadline(ctx, time.Unix(0, q.Expires))
	defer cancel()
	reserved := n.Cluster().Contains(q.IP)
	jobs := make(chan *session, len(neighbors))
	for _, s := range neighbors {
		jobs <- s
	}
	close(jobs)
	results := make(chan lookupReply)
	var workers sync.WaitGroup
	for range min(4, len(neighbors)) {
		workers.Go(func() {
			for s := range jobs {
				if ctx.Err() != nil {
					return
				}
				n.queryNeighbor(ctx, s, q, results)
			}
		})
	}
	go func() { workers.Wait(); close(results) }()
	for reply := range results {
		if ctx.Err() != nil {
			continue
		}
		id, i, ok := n.learnIntroduction(ctx, reply.record, &q)
		if !ok {
			continue
		}
		if prefix := i.match(q, id, reserved); prefix.IsValid() && time.Now().Before(i.authorizedUntil) {
			reply.record, reply.endpoints = i.record, i.Endpoints
			if !send(id, reply) {
				cancel()
			}
		}
	}
}

func (n *Node) lookupNeighbors(q query) []*session {
	n.mu.Lock()
	defer n.mu.Unlock()

	// A rendezvous can use the existing end-to-end session. Route searches
	// need direct legs and at least one hop before the destination.
	origin := len(q.Visited) == 0 && q.Target != nil
	if origin && !q.Route {
		if s := n.preferredSessionLocked(n.peers[*q.Target], false, nil); s != nil && s.failures == 0 {
			return []*session{s}
		}
	}
	var neighbors []*session
	for id, paths := range n.peers {
		if id == q.skip || q.via != (PeerID{}) && id != q.via || slices.Contains(q.Visited, id) {
			continue
		}
		target := q.Target != nil && id == *q.Target
		if origin && target {
			continue
		}
		if s := n.preferredSessionLocked(paths, true, nil); s != nil {
			neighbors = append(neighbors, s)
			if target {
				neighbors[0], neighbors[len(neighbors)-1] = s, neighbors[0]
			}
		}
	}
	return neighbors
}

func (n *Node) queryNeighbor(ctx context.Context, s *session, q query, results chan<- lookupReply) {
	if !n.usable(s) {
		return
	}
	deadline, _ := ctx.Deadline()
	q.Budget = time.Until(deadline)
	if q.local != nil {
		q.Origin = q.local.forSession(s)
	}
	body := q.frame()
	if body == nil {
		return
	}
	c, err := s.openRequest(ctx, opLookup, body)
	if err != nil {
		return
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Now()) })
	defer stop()
	for range maxLookupAnswers {
		record, err := readFrame(c, maxControlFrame)
		if err != nil || len(record) == 0 {
			return
		}
		var reply lookupReply
		if q.Route {
			reply.path, record = parsePath(record)
			count := len(reply.path)
			if count <= len(q.Visited) || len(record) == 0 {
				return
			}
			if !slices.Equal(reply.path[:len(q.Visited)], q.Visited) || reply.path[len(q.Visited)] != s.peer || reply.path[count-1] != *q.Target {
				return
			}
		}
		reply.record, err = s.restoreIntroduction(record)
		if err != nil {
			return
		}
		select {
		case results <- reply:
		case <-ctx.Done():
			return
		}
	}
}

const maxRecentQueries = 1024

type queryKey struct {
	origin PeerID
	id     [16]byte
}

type seenQuery struct {
	neighbor PeerID
	until    time.Time
}

// admitLookup charges all sessions of an authenticated neighbor to one budget.
// Keep half the window available to other neighbors, including new arrivals.
func (n *Node) admitLookup(neighbor PeerID, id queryKey, now time.Time) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	used := 0
	for key, q := range n.queries {
		if !now.Before(q.until) {
			delete(n.queries, key)
		} else if q.neighbor == neighbor {
			used++
		}
	}
	if _, duplicate := n.queries[id]; duplicate || len(n.queries) >= maxRecentQueries || used >= maxRecentQueries/2 {
		return false
	}
	n.queries[id] = seenQuery{neighbor: neighbor, until: now.Add(time.Minute)}
	return true
}

func (n *Node) handleLookup(s *session, reply io.Writer, b []byte) {
	q, ok := parseQuery(b)
	if !ok {
		return
	}
	now := time.Now()
	expires := time.Unix(0, q.Expires)
	if !now.Before(expires) || expires.After(now.Add(lookupLifetime+introductionClockSkew)) || q.Visited[len(q.Visited)-1] != s.peer || slices.Contains(q.Visited, n.id) {
		return
	}
	if q.Route {
		// Leave the query ID available to another incoming branch with capacity.
		n.mu.Lock()
		p := n.policy.Load()
		allowed := len(s.path) == 0 && p.automatic && len(n.circuits) < n.o.MaxCircuits && !n.inboundAtLimitLocked(s.peer) &&
			(*q.Target == n.id || p.members[n.id].Transit && !n.relay.Draining)
		n.mu.Unlock()
		if !allowed {
			return
		}
	}
	if q.Target == nil {
		if !n.policy.Load().discoveryAddress(q.IP) {
			return
		}
	} else if slices.Contains(q.Visited, *q.Target) {
		return
	}
	ctx, cancel := context.WithTimeout(n.ctx, min(q.Budget, n.o.DialTimeout, expires.Sub(now)))
	defer cancel()
	p := n.policy.Load()
	var record, firstHop signedIntroduction
	var err error
	if len(q.Visited) == 1 {
		record, err = s.restoreIntroduction(q.Origin)
		firstHop = record
	} else {
		record, err = cms.Restore(q.Origin, n.o.Auth.ClusterCA, nil, nil)
	}
	if err != nil {
		return
	}
	identity, intro, err := n.verifyIntroduction(ctx, p, record, &q)
	if err != nil || ctx.Err() != nil || !n.usable(s) {
		return
	}
	origin := identity.ID
	if !n.admitLookup(s.peer, queryKey{origin, q.ID}, time.Now()) || !n.cacheIntroduction(p, identity, &intro, true) {
		return
	}
	// A probe to the origin would disclose our physical source address even
	// when the signed introduction contains no endpoints.
	if q.Target != nil && *q.Target == n.id && !q.Route && !n.o.Transport.HideEndpoints {
		n.punch(origin, intro.Endpoints)
	}
	q.Visited = append(q.Visited, n.id)
	n.runLookup(ctx, q, firstHop, func(answer lookupReply) bool {
		if answer.local != nil {
			answer.record = answer.local.forSession(s)
		} else {
			wire, err := cms.Forward(answer.record, n.o.Auth.ClusterCA)
			if err != nil {
				return false
			}
			answer.record = wire
		}
		return n.usable(s) && writeFrame(reply, answer.frame()) == nil
	})
}
