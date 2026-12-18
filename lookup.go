package waysplice

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/netip"
	"slices"
	"sync"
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

type query struct {
	ID        string             `json:"id"`
	IP        netip.Addr         `json:"ip"`
	Target    *PeerID            `json:"target,omitempty"` // Peer sought by a rendezvous or a relay path query.
	Origin    signedIntroduction `json:"-"`
	Visited   []PeerID           `json:"visited"`
	Route     bool               `json:"route,omitempty"` // Request the live path to Target.
	Expires   int64              `json:"expires"`
	Signature []byte             `json:"signature"`
	Budget    time.Duration      `json:"budget"`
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
			call.answered = n.runLookup(search, ip, nil, nil)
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
	match  IPMatch
	record signedIntroduction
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
	add := func(id PeerID, intro learnedIntroduction) {
		if len(intro.record) == 0 || !intro.active(n.peerPathOverrides[id], now) {
			return
		}
		if prefix := intro.match(q, id, reserved); prefix.IsValid() {
			answers = append(answers, lookupAnswer{IPMatch{Peer: id, Prefix: prefix, Addresses: intro.Addresses, Endpoints: intro.Endpoints, ValidUntil: intro.authorizedUntil}, intro.record})
		}
	}
	cred := n.cred.Load()
	if local.grantLeaf == cred.cmsSigner.Leaf {
		add(n.id, learnedIntroduction{introduction: local.introduction, record: local.record, authorizedUntil: earlierDeadline(cred.until, local.Expires)})
	}
	switch {
	case q.Target != nil:
		return answers
	case peers != nil:
		for id := range peers {
			if intro, ok := n.discovered[id]; ok {
				add(id, intro)
			}
		}
	case primary:
		if owner, ok := n.discoveredOwners[q.IP]; ok {
			add(owner, n.discovered[owner])
		}
	default:
		for id, intro := range n.discovered {
			add(id, intro)
		}
	}
	return answers
}

const lookupLifetime = 30 * time.Second

// Only the remaining budget and the suffix of the forwarding path change at each hop.
func (q query) digest(cluster [sha256.Size]byte) [sha256.Size]byte {
	q.Visited = q.Visited[:1]
	q.Budget = 0
	q.Signature = nil
	metadata, _ := json.Marshal(q)
	origin := sha256.Sum256(q.Origin)
	h := sha256.New()
	h.Write(cluster[:])
	h.Write(origin[:])
	h.Write(metadata)
	return [sha256.Size]byte(h.Sum(nil))
}

// Keep the CMS record binary: base64 expansion plus an ML-DSA-87 signature
// and the full hop list would exceed the 64 KiB control limit.
func (q query) frame() []byte {
	metadata, err := json.Marshal(q)
	if err != nil || len(q.Origin) == 0 || len(q.Origin) > pki.MaxDocument || 2+len(q.Origin)+len(metadata) > maxControlFrame {
		return nil
	}
	body := make([]byte, 2, 2+len(q.Origin)+len(metadata))
	binary.BigEndian.PutUint16(body, uint16(len(q.Origin)))
	body = append(body, q.Origin...)
	return append(body, metadata...)
}

func (n *Node) newQuery(ip netip.Addr, target *PeerID, route bool) (query, error) {
	intro := n.localIntroduction(n.policy.Load())
	cred := n.cred.Load()
	if len(intro.record) == 0 || intro.grantLeaf != cred.cmsSigner.Leaf {
		return query{}, ErrPathPolicy
	}
	var nonce [16]byte
	rand.Read(nonce[:])
	q := query{
		ID: hex.EncodeToString(nonce[:]), IP: ip, Target: target, Route: route,
		Origin: intro.record, Visited: []PeerID{n.id},
		Expires: min(intro.Expires.UnixNano(), time.Now().Add(lookupLifetime).UnixNano()),
	}
	sig, err := pki.SignLookup(cred.cmsSigner.PrivateKey.(crypto.Signer), q.digest(n.clusterFingerprint))
	q.Signature = sig
	return q, err
}

func (n *Node) runLookup(ctx context.Context, ip netip.Addr, target *PeerID, route func(lookupReply) bool) map[PeerID]bool {
	if ctx.Err() != nil {
		return nil
	}
	q, err := n.newQuery(ip, target, route != nil)
	if err != nil {
		return nil
	}
	ctx, cancel := context.WithDeadline(ctx, time.Unix(0, q.Expires))
	defer cancel()
	return n.forwardLookup(ctx, q, route)
}

type lookupReply struct {
	record signedIntroduction
	path   []PeerID
}

// Route replies prefix the signed introduction with the live hop list.
// The path is a hint; each circuit hop verifies its own authenticated legs.
func (r lookupReply) frame() []byte {
	if len(r.path) == 0 {
		return r.record
	}
	body := make([]byte, 1, 1+len(r.path)*len(PeerID{})+len(r.record))
	body[0] = byte(len(r.path))
	for _, id := range r.path {
		body = append(body, id[:]...)
	}
	return append(body, r.record...)
}

// Each branch streams bounded, individual CMS records so one large chain
// cannot crowd other gateways out of the same control frame.
func (n *Node) forwardLookup(ctx context.Context, q query, yield func(lookupReply) bool) map[PeerID]bool {
	cluster := n.Cluster()
	primary := cluster.ValidPrimary(q.IP)
	reserved := cluster.Contains(q.IP)
	seen := make(map[PeerID]bool)
	send := func(id PeerID, reply lookupReply) bool {
		if seen[id] {
			return true
		}
		seen[id] = true
		return (yield == nil || yield(reply)) && !primary && !q.Route && len(seen) < maxLookupAnswers
	}
	// At the origin a fresh lookup must reach a neighbor, even when the
	// configured gateway has a cached introduction without its new route.
	var cachedPeers map[PeerID]bool
	if yield == nil {
		cachedPeers = map[PeerID]bool{n.id: true}
	}
	for _, answer := range n.cachedAnswers(q, cachedPeers) {
		reply := lookupReply{record: answer.record}
		if q.Route {
			reply.path = q.Visited
		}
		if !send(answer.match.Peer, reply) {
			return seen
		}
	}
	if ctx.Err() != nil || len(q.Visited) >= maxCircuitNodes {
		return seen
	}
	n.mu.Lock()
	if q.Route && n.id != q.Visited[0] && (!n.policy.Load().members[n.id].Transit || n.relay.Draining) {
		n.mu.Unlock()
		return seen
	}
	var neighbors []*session
	for id, paths := range n.peers {
		if slices.Contains(q.Visited, id) {
			continue
		}
		if s := n.preferredSessionLocked(paths, true, nil); s != nil {
			neighbors = append(neighbors, s)
			if q.Target != nil && id == *q.Target {
				neighbors[0], neighbors[len(neighbors)-1] = s, neighbors[0]
			}
		}
	}
	n.mu.Unlock()
	if len(neighbors) == 0 {
		return seen
	}
	ctx, cancel := context.WithCancel(ctx)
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
		id, ok := n.learnIntroduction(ctx, reply.record, &q)
		if !ok {
			continue
		}
		n.mu.Lock()
		i := n.discovered[id]
		n.mu.Unlock()
		if prefix := i.match(q, id, reserved); prefix.IsValid() && time.Now().Before(i.authorizedUntil) {
			reply.record = i.record
			if !send(id, reply) {
				cancel()
			}
		}
	}
	cancel()
	return seen
}

func (n *Node) queryNeighbor(ctx context.Context, s *session, q query, results chan<- lookupReply) {
	if !n.usable(s) {
		return
	}
	deadline, _ := ctx.Deadline()
	q.Budget = time.Until(deadline)
	body := q.frame()
	if body == nil || q.Budget <= 0 {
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
		reply := lookupReply{record: record}
		if q.Route {
			count := int(record[0])
			offset := 1 + count*len(PeerID{})
			if count <= len(q.Visited) || count > maxCircuitNodes || offset >= len(record) {
				return
			}
			reply.path = make([]PeerID, count)
			for i := range reply.path {
				copy(reply.path[i][:], record[1+i*len(PeerID{}):])
				if reply.path[i] == (PeerID{}) || slices.Contains(reply.path[:i], reply.path[i]) {
					return
				}
			}
			if !slices.Equal(reply.path[:len(q.Visited)], q.Visited) || reply.path[len(q.Visited)] != s.peer || reply.path[count-1] != *q.Target {
				return
			}
			reply.record = record[offset:]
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
	id     string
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
	var q query
	if len(b) < 2 {
		return
	}
	size := int(binary.BigEndian.Uint16(b))
	if size == 0 || size > pki.MaxDocument || 2+size >= len(b) || !decodeControl(b[2+size:], &q) {
		return
	}
	q.Origin = b[2 : 2+size]
	now := time.Now()
	expires := time.Unix(0, q.Expires)
	if !now.Before(expires) || expires.After(now.Add(lookupLifetime+introductionClockSkew)) || len(q.Signature) == 0 || len(q.ID) != 32 || q.Budget <= 0 {
		return
	}
	if nonce, err := hex.DecodeString(q.ID); err != nil || hex.EncodeToString(nonce) != q.ID {
		return
	}
	if len(q.Visited) == 0 || len(q.Visited) >= maxCircuitNodes || q.Visited[len(q.Visited)-1] != s.peer || slices.Contains(q.Visited, n.id) {
		return
	}
	for i, id := range q.Visited {
		if id == (PeerID{}) || slices.Contains(q.Visited[:i], id) {
			return
		}
	}
	if q.Route && (q.Target == nil || len(s.path) != 0 || !n.policy.Load().automatic) {
		return
	}
	if q.Target == nil {
		if !n.policy.Load().discoveryAddress(q.IP) {
			return
		}
	} else if *q.Target == (PeerID{}) || slices.Contains(q.Visited, *q.Target) || q.IP.IsValid() {
		return
	}
	ctx, cancel := context.WithTimeout(n.ctx, min(q.Budget, n.o.DialTimeout, expires.Sub(now)))
	defer cancel()
	p := n.policy.Load()
	identity, intro, err := n.verifyIntroduction(ctx, p, q.Origin, &q)
	if err != nil || ctx.Err() != nil || !n.usable(s) {
		return
	}
	origin := identity.ID
	if !n.admitLookup(s.peer, queryKey{origin, q.ID}, time.Now()) || !n.cacheIntroduction(p, identity, intro) {
		return
	}
	// A probe to the origin would disclose our physical source address even
	// when the signed introduction contains no endpoints.
	if q.Target != nil && *q.Target == n.id && !q.Route && !n.o.Transport.HideEndpoints {
		n.punch(origin)
	}
	q.Visited = append(q.Visited, n.id)
	n.forwardLookup(ctx, q, func(answer lookupReply) bool {
		return n.usable(s) && writeFrame(reply, answer.frame()) == nil
	})
}
