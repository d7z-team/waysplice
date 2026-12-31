package waysplice

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
	"maps"
	"slices"
	"time"

	"gopkg.d7z.net/waysplice/internal/cms"
	"gopkg.d7z.net/waysplice/internal/protocol"
	"gopkg.d7z.net/waysplice/pki"

	"golang.org/x/time/rate"
)

// ErrTopologyDenied means the current grant does not permit a cluster query.
var ErrTopologyDenied = errors.New("cluster grant does not permit topology queries")

const (
	maxTopologyBytes   = 4 << 20
	maxTopologyLegs    = 8192
	maxTopologyReports = 2048
)

var topologyKEM = hpke.DHKEM(ecdh.X25519())

type topologyQueries struct {
	active          *topologyCall
	seen            map[queryKey]time.Time
	slots           chan struct{}
	verify, collect *rate.Limiter
}

type topologyCall struct {
	cancel  context.CancelFunc
	done    chan struct{}
	waiters int
	result  TopologySnapshot
	err     error
}

// QueryTopology collects signed, point-in-time reports over existing connections.
// Concurrent callers share the collection. Unreachable branches yield a partial
// snapshot. No result is retained for a later query.
func (n *Node) QueryTopology(ctx context.Context) (TopologySnapshot, error) {
	if err := ctx.Err(); err != nil {
		return TopologySnapshot{}, err
	}
	n.mu.Lock()
	p, cred := n.policy.Load(), n.cred.Load()
	if err := n.state.runningError(); err != nil {
		n.mu.Unlock()
		return TopologySnapshot{}, err
	}
	if !cred.identity.TopologyRead || !n.ready(p) {
		n.mu.Unlock()
		return TopologySnapshot{}, ErrTopologyDenied
	}
	if n.reviewing.Load() {
		n.mu.Unlock()
		return TopologySnapshot{}, ErrPolicyUpdating
	}
	call := n.topologyQueries.active
	if call == nil {
		if !n.topologyQueries.collect.Allow() {
			n.mu.Unlock()
			return TopologySnapshot{}, ErrQueueFull
		}
		run, cancel := context.WithTimeout(n.ctx, min(queryLifetime, n.o.DialTimeout))
		call = &topologyCall{done: make(chan struct{}), cancel: cancel}
		n.topologyQueries.active = call
		n.wg.Go(func() {
			defer cancel()
			call.result, call.err = n.collectTopology(run, p, cred)
			n.mu.Lock()
			if n.topologyQueries.active == call {
				n.topologyQueries.active = nil
			}
			close(call.done)
			n.mu.Unlock()
		})
	}
	call.waiters++
	n.mu.Unlock()
	select {
	case <-ctx.Done():
		n.mu.Lock()
		if n.topologyQueries.active == call {
			call.waiters--
			if call.waiters == 0 {
				n.topologyQueries.active = nil
				call.cancel()
			}
		}
		n.mu.Unlock()
		return TopologySnapshot{}, ctx.Err()
	case <-call.done:
	}
	if err := ctx.Err(); err != nil {
		return TopologySnapshot{}, err
	}
	if n.ctx.Err() != nil {
		return TopologySnapshot{}, ErrNodeClosed
	}
	if !n.ready(p) || n.cred.Load() != cred || n.reviewing.Load() {
		return TopologySnapshot{}, ErrTopologyDenied
	}
	// Detaching the call freezes waiters before done is closed.
	if call.waiters > 1 && call.err == nil {
		return call.result.clone(), nil
	}
	return call.result, call.err
}

func (n *Node) collectTopology(ctx context.Context, policy *topologyView, cred *credentials) (TopologySnapshot, error) {
	local := n.topologyReport(cred)
	out := TopologySnapshot{Observer: n.id}
	// Count every leg of a circuit so nested peer IDs also fit the local API.
	remaining := maxTopologyLegs
	add := func(r TopologyReport) bool {
		for i, path := range r.Paths {
			remaining -= max(1, len(path.Circuit)-1)
			if remaining < 0 {
				r.Paths, r.Truncated = r.Paths[:i], true
				break
			}
		}
		out.Reports = append(out.Reports, r)
		return remaining >= 0
	}
	known := make(map[PeerID]bool)
	for _, id := range policy.allMembers {
		known[id] = true
	}
	n.mu.Lock()
	for id, intro := range n.introductions.byPeer {
		if intro.active(n.peerPathOverrides[id], local.SampledAt) {
			known[id] = true
		}
	}
	n.mu.Unlock()
	if !add(local) || len(local.Paths) == 0 {
		out.summarize(known)
		return out, nil
	}
	key, err := topologyKEM.GenerateKey()
	if err != nil {
		return TopologySnapshot{}, err
	}
	var id [queryIDSize]byte
	rand.Read(id[:])
	issued := local.SampledAt
	expires := earlierDeadline(cred.until, issued.Add(queryLifetime))
	req := protocol.TopologyRequest{
		Cluster: n.clusterFingerprint[:], Origin: n.id[:], Instance: n.instance[:], Id: id[:],
		Issued: issued.UnixNano(), Expires: expires.UnixNano(), ReplyKey: key.PublicKey().Bytes(),
	}
	body, err := req.MarshalVT()
	if err != nil {
		return TopologySnapshot{}, err
	}
	signed, err := cms.Encode(policy.cluster.Network(), "topology-query", body, cred.cmsSigner, true, protocol.MaxControlFrame)
	if err != nil {
		return TopologySnapshot{}, err
	}
	wire, err := signed.Forward(n.o.Auth.ClusterCA)
	if err != nil {
		return TopologySnapshot{}, err
	}
	digest := sha256.Sum256(signed.DER)
	seen := make(map[peerInstance]bool)
	complete := n.streamTopology(ctx, policy, wire, []PeerID{n.id}, func(from *session, data []byte) bool {
		report, err := n.openTopologyReport(ctx, policy, key, digest, issued, from, data)
		if err != nil {
			out.Partial = true
			return true
		}
		k := peerInstance{report.Peer, report.Instance}
		if seen[k] {
			return true
		}
		seen[k] = true
		return add(report)
	})
	out.Partial = out.Partial || !complete
	out.summarize(known)
	return out, nil
}

type topologyReply struct {
	from *session
	data []byte
}

// A zero-length frame finishes a branch. Closing without it preserves any
// reports already received but marks the collection incomplete.
func (n *Node) streamTopology(parent context.Context, policy *topologyView, signed []byte, visited []PeerID, consume func(*session, []byte) bool) bool {
	n.mu.Lock()
	var neighbors []*session
	for id, paths := range n.peers {
		if slices.Contains(visited, id) {
			continue
		}
		if s := n.preferredSessionLocked(paths, true, nil); s != nil {
			neighbors = append(neighbors, s)
		}
	}
	n.mu.Unlock()
	if len(neighbors) == 0 {
		return true
	}
	if len(visited) >= maxCircuitNodes {
		return false
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	q := protocol.TopologyQuery{SignedRequest: signed, Visited: appendPath(nil, visited)}
	results := branchReplies(ctx, neighbors, func(ctx context.Context, s *session, results chan<- topologyReply) {
		// A branch can wait for a worker while the relay drains or policy changes.
		n.mu.Lock()
		allowed := n.ready(policy) && !n.reviewing.Load()
		if allowed && len(visited) > 1 {
			allowed = !n.relay.Draining && n.circuitAllowedLocked(append(slices.Clip(visited), s.peer))
		}
		n.mu.Unlock()
		if !allowed {
			results <- topologyReply{}
			return
		}
		for data, err := range s.queryFrames(ctx, protocol.Op_TOPOLOGY, &q) {
			if err != nil {
				results <- topologyReply{}
				return
			}
			select {
			case results <- topologyReply{s, data}:
			case <-ctx.Done():
				return
			}
		}
	})
	complete := true
	count, total := 0, 0
	for r := range results {
		if r.data == nil || ctx.Err() != nil {
			complete = false
			continue
		}
		count++
		total += len(r.data)
		if count > maxTopologyReports || total > maxTopologyBytes || !consume(r.from, r.data) {
			complete = false
			cancel()
		}
	}
	return complete && ctx.Err() == nil
}

type verifiedTopologyQuery struct {
	origin   pki.Identity
	id       [queryIDSize]byte
	visited  []PeerID
	signed   []byte
	digest   [sha256.Size]byte
	key      hpke.PublicKey
	deadline time.Time
}

func (n *Node) verifyTopologyQuery(s *session, policy *topologyView, data []byte) *verifiedTopologyQuery {
	var q protocol.TopologyQuery
	if q.UnmarshalVTUnsafe(data) != nil {
		return nil
	}
	visited := parsePath(q.Visited)
	if len(visited) == 0 || len(visited) >= maxCircuitNodes || visited[len(visited)-1] != s.peer || slices.Contains(visited, n.id) {
		return nil
	}
	request, err := cms.Restore(q.SignedRequest, n.o.Auth.ClusterCA, nil, nil)
	if err != nil {
		return nil
	}
	body, chain, err := request.Verify(policy.cluster.Network(), "topology-query")
	if err != nil {
		return nil
	}
	var req protocol.TopologyRequest
	if req.UnmarshalVTUnsafe(body) != nil || !bytes.Equal(req.Cluster, n.clusterFingerprint[:]) ||
		!bytes.Equal(req.Origin, visited[0][:]) || len(req.Instance) != len(InstanceID{}) || InstanceID(req.Instance) == (InstanceID{}) ||
		len(visited) == 1 && !bytes.Equal(req.Instance, s.instance[:]) || len(req.Id) != queryIDSize {
		return nil
	}
	now := time.Now()
	issued, expires := time.Unix(0, req.Issued), time.Unix(0, req.Expires)
	if !now.Before(expires) || !issued.Before(expires) || issued.After(now.Add(introductionClockSkew)) || expires.Sub(issued) > queryLifetime {
		return nil
	}
	key, err := topologyKEM.NewPublicKey(req.ReplyKey)
	if err != nil {
		return nil
	}
	deadline := earlierDeadline(now.Add(n.o.DialTimeout), expires)
	ctx, cancel := context.WithDeadline(s.ctx, deadline)
	defer cancel()
	origin, _, until, err := n.authorizeObjectSigner(ctx, policy, chain)
	if err != nil || origin.ID != visited[0] || !origin.TopologyRead {
		return nil
	}
	return &verifiedTopologyQuery{
		origin: origin, id: [queryIDSize]byte(req.Id), visited: append(visited, n.id),
		signed: q.SignedRequest, digest: sha256.Sum256(request.DER), key: key,
		deadline: earlierDeadline(deadline, until),
	}
}

func (n *Node) handleTopology(s *session, c io.Writer, data []byte) {
	gate := &n.topologyQueries
	select {
	case gate.slots <- struct{}{}:
		defer func() { <-gate.slots }()
	default:
		return
	}
	policy, cred := n.policy.Load(), n.cred.Load()
	if !n.ready(policy) || n.reviewing.Load() || !gate.verify.Allow() {
		return
	}
	q := n.verifyTopologyQuery(s, policy, data)
	if q == nil {
		return
	}
	ctx, cancel := context.WithDeadline(s.ctx, q.deadline)
	defer cancel()
	allowedLocked := func() bool {
		if ctx.Err() != nil || !time.Now().Before(q.deadline) || !n.ready(policy) || n.reviewing.Load() ||
			n.cred.Load() != cred || !n.usableLocked(s) || n.addressConflictLocked(q.origin) {
			return false
		}
		return len(q.visited) == 2 || n.relayPathAllowedLocked(q.visited, q.origin.Addresses)
	}
	n.mu.Lock()
	if !allowedLocked() {
		n.mu.Unlock()
		return
	}
	k := queryKey{q.origin.ID, q.id}
	now := time.Now()
	if now.Before(gate.seen[k]) {
		n.mu.Unlock()
		_ = protocol.WriteFrame(c, 0, protocol.Raw(nil))
		return
	}
	maps.DeleteFunc(gate.seen, func(_ queryKey, end time.Time) bool { return !now.Before(end) })
	if len(gate.seen) >= maxRecentQueries || !gate.collect.Allow() {
		n.mu.Unlock()
		return
	}
	gate.seen[k] = now.Add(queryRetention)
	transit := policy.members[n.id].Transit && !n.relay.Draining
	n.mu.Unlock()

	sealed, err := n.sealTopologyReport(n.topologyReport(cred), cred, q.key, q.digest)
	if err != nil {
		return
	}
	send := func(from *session, b []byte) bool {
		n.mu.Lock()
		ok := allowedLocked() && (from == nil || !n.relay.Draining && n.usableLocked(from))
		n.mu.Unlock()
		return ok && protocol.WriteFrame(c, 0, protocol.Raw(b)) == nil
	}
	if !send(nil, sealed) {
		return
	}
	if transit && !n.streamTopology(ctx, policy, q.signed, q.visited, send) {
		return
	}
	send(nil, nil)
}
