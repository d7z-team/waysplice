package waysplice

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"net/netip"
	"slices"
	"sync"
	"time"

	"gopkg.d7z.net/waysplice/internal/cms"
	"gopkg.d7z.net/waysplice/internal/protocol"
	"gopkg.d7z.net/waysplice/pki"
)

const (
	queryIDSize      = 16
	lookupLifetime   = 30 * time.Second
	maxLookupAnswers = 64
	maxRecentQueries = 1024
)

type query struct {
	ID          [queryIDSize]byte
	IP          netip.Addr
	Target      *PeerID          // Peer sought by a rendezvous or a relay path query.
	wire        *protocol.Lookup // Immutable while querying neighbors.
	local       *introductionWire
	skip        PeerID // Origin-only first hop excluded from a second route search.
	via         PeerID // Origin-only first hop for a relay trial.
	recheckIPv4 []uint32
	Visited     []PeerID
	Route       bool // Request the live path to Target.
	Expires     int64
}

// A provider's current record can withdraw the route that prompted the query.
func (q *query) rechecks(primary netip.Addr) bool {
	return len(q.recheckIPv4) > 0 && slices.Contains(q.recheckIPv4, binary.BigEndian.Uint32(primary.AsSlice()))
}

func (p *topologyView) discoveryAddress(ip netip.Addr) bool {
	if ip.Zone() != "" || !isTunnelUnicast(ip) || p.cluster.InAnycastPool(ip) && (!p.automatic || !p.cluster.ValidAnycast(ip)) {
		return false
	}
	return ip != p.directedBroadcast
}

func (i *introduction) match(q *query, id PeerID, meshAddress bool) netip.Prefix {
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

type cachedAnswer struct {
	match   IPMatch
	version introductionVersion
	record  []byte
	local   *introductionWire
}

type lookupVersions map[PeerID]introductionVersion

// A nil remote set includes all cached peers. A refresh includes the local
// advertisement and current records from peers that answered its round.
func (n *Node) cachedAnswers(q query, remote lookupVersions) []cachedAnswer {
	// Live rendezvous requires a reply from the target itself.
	if q.Target != nil && *q.Target != n.id {
		return nil
	}
	p := n.policy.Load()
	primary := p.cluster.ValidPrimary(q.IP)
	reserved := p.cluster.Contains(q.IP)
	var local cachedIntroduction
	addresses := n.Addresses()
	self := p.members[n.id]
	localCandidate := q.Target != nil || q.IP == addresses.IPv4 || q.IP == addresses.IPv6 || q.rechecks(addresses.IPv4) ||
		slices.Contains(self.AnycastIPs, q.IP) || !reserved && len(self.RoutedPrefixes) > 0
	if localCandidate {
		local = n.localIntroduction(p)
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if !n.ready(p) {
		return nil
	}
	now := time.Now()
	var answers []cachedAnswer
	add := func(id PeerID, intro learnedIntroduction, wire *introductionWire) {
		if len(intro.record) == 0 || !intro.active(n.peerPathOverrides[id], now) {
			return
		}
		if prefix := intro.match(&q, id, reserved); prefix.IsValid() || q.rechecks(intro.IPv4) {
			answers = append(answers, cachedAnswer{
				match:   IPMatch{Peer: id, Prefix: prefix, Addresses: intro.Addresses, Endpoints: intro.Endpoints, ValidUntil: intro.authorizedUntil},
				version: intro.introductionVersion, record: intro.record, local: wire,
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
	case remote != nil:
		for id, version := range remote {
			if intro, ok := n.introductions.byPeer[id]; ok && intro.atLeast(version) {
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

// Relays can change the budget, path suffix and certificate transport. The
// signature binds the first hop and the exact Query, including unknown fields.
func (q *query) digest(cluster [sha256.Size]byte, record []byte) [sha256.Size]byte {
	origin := sha256.Sum256(record)
	h := sha256.New()
	h.Write(cluster[:])
	h.Write(origin[:])
	h.Write(q.Visited[0][:])
	h.Write(q.wire.Query)
	return [sha256.Size]byte(h.Sum(nil))
}

func (n *Node) newQuery(intro *cachedIntroduction, q query) (query, error) {
	cred := n.cred.Load()
	if !intro.signedBy(cred) {
		return query{}, ErrPathPolicy
	}
	cluster := n.Cluster()
	if q.Target == nil && !cluster.ValidPrimary(q.IP) {
		n.mu.Lock()
		now, reserved := time.Now(), cluster.Contains(q.IP)
		for id, known := range n.introductions.byPeer {
			if known.active(n.peerPathOverrides[id], now) && known.match(&q, id, reserved).IsValid() {
				q.recheckIPv4 = append(q.recheckIPv4, binary.BigEndian.Uint32(known.IPv4.AsSlice()))
				if len(q.recheckIPv4) == maxLookupAnswers {
					break
				}
			}
		}
		n.mu.Unlock()
	}
	rand.Read(q.ID[:])
	q.Expires = min(intro.Expires.UnixNano(), time.Now().Add(lookupLifetime).UnixNano())
	target := protocol.Query{Id: q.ID[:], Expires: q.Expires, RecheckIpv4: q.recheckIPv4}
	switch {
	case q.Target != nil:
		target.Kind = protocol.Query_PEER
		if q.Route {
			target.Kind = protocol.Query_ROUTE
		}
		target.Target = q.Target[:]
	case q.IP.Is4():
		target.Kind = protocol.Query_IPV4
		target.Target = q.IP.AsSlice()
	default:
		target.Kind = protocol.Query_IPV6
		target.Target = q.IP.AsSlice()
	}
	body, err := target.MarshalVT()
	if err != nil {
		return query{}, err
	}
	q.local = intro.wire
	q.Visited = []PeerID{n.id}
	q.wire = &protocol.Lookup{Query: body, Visited: n.id[:], Origin: intro.wire.forward}
	q.wire.Signature, err = pki.SignLookup(cred.cmsSigner.PrivateKey.(crypto.Signer), q.digest(n.clusterFingerprint, intro.record))
	return q, err
}

func parseQuery(body []byte) (query, bool) {
	var wire protocol.Lookup
	if len(body) > protocol.MaxControlFrame || wire.UnmarshalVTUnsafe(body) != nil {
		return query{}, false
	}
	if wire.BudgetNanos <= 0 || len(wire.Signature) == 0 || len(wire.Origin) == 0 {
		return query{}, false
	}
	var target protocol.Query
	if target.UnmarshalVTUnsafe(wire.Query) != nil || len(target.Id) != queryIDSize || target.Expires <= 0 {
		return query{}, false
	}
	q := query{ID: [queryIDSize]byte(target.Id), Expires: target.Expires, wire: &wire, Visited: parsePath(wire.Visited)}
	if len(q.Visited) == 0 || len(q.Visited) >= maxCircuitNodes {
		return query{}, false
	}
	switch target.Kind {
	case protocol.Query_IPV4, protocol.Query_IPV6:
		ip, ok := netip.AddrFromSlice(target.Target)
		if !ok || ip.Is4In6() || ip.Is4() != (target.Kind == protocol.Query_IPV4) || len(target.RecheckIpv4) > maxLookupAnswers {
			return query{}, false
		}
		q.IP = ip
		q.recheckIPv4 = target.RecheckIpv4
	case protocol.Query_PEER, protocol.Query_ROUTE:
		if len(target.Target) != len(PeerID{}) || len(target.RecheckIpv4) != 0 {
			return query{}, false
		}
		id := PeerID(target.Target)
		if id == (PeerID{}) || slices.Contains(q.Visited, id) {
			return query{}, false
		}
		q.Target = &id
		q.Route = target.Kind == protocol.Query_ROUTE
	default:
		return query{}, false
	}
	return q, true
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
	object    cms.Object
	wire      protocol.LookupReply
	version   introductionVersion
	local     *introductionWire
	path      []PeerID
	endpoints []Endpoint
}

func (n *Node) runLookup(ctx context.Context, q query, record *cms.Object, yield func(lookupReply) bool) (lookupVersions, []Endpoint) {
	seen := make(lookupVersions)
	if ctx.Err() != nil {
		return seen, nil
	}
	singleAnswer := q.Target != nil || n.Cluster().ValidPrimary(q.IP)
	sent := 0
	send := func(id PeerID, reply lookupReply) bool {
		if seen[id].atLeast(reply.version) {
			return true
		}
		seen[id] = reply.version
		sent++
		return (yield == nil || yield(reply)) && !singleAnswer && sent < maxLookupAnswers
	}
	// Only relays may answer a fresh lookup from their remote cache.
	origin := record == nil
	var remote lookupVersions
	if origin {
		remote = seen
	}
	for _, answer := range n.cachedAnswers(q, remote) {
		reply := lookupReply{object: cms.Object{DER: answer.record}, version: answer.version, local: answer.local}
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
	} else {
		wire, err := record.Forward(n.o.Auth.ClusterCA)
		if err != nil {
			return seen, nil
		}
		q.wire.Origin = wire
		// The received path may be immediately followed by the signature in the frame.
		q.wire.Visited = appendPath(nil, q.Visited)
	}
	n.queryNeighbors(ctx, q, neighbors, send)
	return seen, advertised
}

// Each branch streams bounded, individual CMS records so one large chain
// cannot crowd other gateways out of the same control frame.
func (n *Node) queryNeighbors(ctx context.Context, q query, neighbors []*session, send func(PeerID, lookupReply) bool) {
	ctx, cancel := context.WithDeadline(ctx, time.Unix(0, q.Expires))
	defer cancel()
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
		if id, ok := n.learnLookupReply(ctx, &q, &reply); ok && !send(id, reply) {
			cancel()
		}
	}
}

func (n *Node) learnLookupReply(ctx context.Context, q *query, reply *lookupReply) (PeerID, bool) {
	p := n.policy.Load()
	identity, intro, err := n.verifyIntroduction(ctx, p, reply.object, nil)
	if err != nil {
		return PeerID{}, false
	}
	matches := func() bool {
		return q.rechecks(intro.IPv4) || intro.match(q, identity.ID, p.cluster.Contains(q.IP)).IsValid()
	}
	revision := intro.Revision
	if !matches() || !n.cacheIntroduction(p, identity, &intro, q.Target != nil) {
		return PeerID{}, false
	}
	// A newer cached record can withdraw a route in a delayed reply.
	if intro.Revision != revision {
		if !matches() {
			return PeerID{}, false
		}
		reply.object = cms.Object{DER: intro.record}
		reply.wire = protocol.LookupReply{}
	}
	reply.version, reply.endpoints = intro.introductionVersion, intro.Endpoints
	return identity.ID, true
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
	// Only branch-local fields may change while the other workers send.
	wire := *q.wire
	wire.BudgetNanos = int64(min(time.Until(deadline), lookupLifetime))
	if wire.BudgetNanos <= 0 {
		return
	}
	if q.local != nil {
		wire.Origin = q.local.forSession(s)
	}
	c, err := s.openRequest(ctx, protocol.Op_LOOKUP, &wire)
	if err != nil {
		return
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Now()) })
	defer stop()
	for range maxLookupAnswers {
		body, err := protocol.ReadFrame(c, protocol.MaxControlFrame)
		if err != nil || len(body) == 0 {
			return
		}
		var reply lookupReply
		if reply.wire.UnmarshalVTUnsafe(body) != nil || len(reply.wire.Record) == 0 || q.Route != (len(reply.wire.Path) > 0) {
			return
		}
		if q.Route {
			reply.path = parsePath(reply.wire.Path)
			count := len(reply.path)
			next := len(q.Visited)
			if count <= next || reply.path[next] != s.peer || reply.path[count-1] != *q.Target || !slices.Equal(reply.path[:next], q.Visited) {
				return
			}
		}
		reply.object, err = s.restoreIntroduction(reply.wire.Record)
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

type queryKey struct {
	origin PeerID
	id     [queryIDSize]byte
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
	if !now.Before(expires) || expires.After(now.Add(lookupLifetime+introductionClockSkew)) {
		return
	}
	if q.Visited[len(q.Visited)-1] != s.peer || slices.Contains(q.Visited, n.id) {
		return
	}
	p := n.policy.Load()
	if q.Target == nil {
		if !p.discoveryAddress(q.IP) || len(q.recheckIPv4) > 0 && p.cluster.ValidPrimary(q.IP) {
			return
		}
		for _, addr := range q.recheckIPv4 {
			var b [4]byte
			binary.BigEndian.PutUint32(b[:], addr)
			if !p.cluster.ValidPrimary(netip.AddrFrom4(b)) {
				return
			}
		}
	}
	if q.Route {
		// Leave the query ID available to another incoming branch with capacity.
		n.mu.Lock()
		allowed := len(s.path) == 0 && p.automatic && len(n.circuits) < n.o.MaxCircuits && !n.inboundAtLimitLocked(s.peer) &&
			(*q.Target == n.id || p.members[n.id].Transit && !n.relay.Draining)
		n.mu.Unlock()
		if !allowed {
			return
		}
	}
	ctx, cancel := context.WithTimeout(n.ctx, min(time.Duration(q.wire.BudgetNanos), n.o.DialTimeout, expires.Sub(now)))
	defer cancel()
	var record cms.Object
	var err error
	if len(q.Visited) == 1 {
		record, err = s.restoreIntroduction(q.wire.Origin)
	} else {
		record, err = cms.Restore(q.wire.Origin, n.o.Auth.ClusterCA, nil, nil)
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
	n.runLookup(ctx, q, &record, func(answer lookupReply) bool {
		if answer.local != nil {
			answer.wire.Record = answer.local.forSession(s)
		} else {
			wire, err := answer.object.Forward(n.o.Auth.ClusterCA)
			if err != nil {
				return false
			}
			answer.wire.Record = wire
		}
		if q.Route && len(answer.wire.Path) == 0 {
			answer.wire.Path = appendPath(nil, answer.path)
		}
		return n.usable(s) && protocol.WriteFrame(reply, 0, &answer.wire) == nil
	})
}
