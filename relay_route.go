package waysplice

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"time"
)

const (
	maxCircuitAttempts = 8
	maxSearchEdges     = 4096
)

type relayBranch struct {
	first PeerID
	rank  [sha256.Size]byte
	path  []PeerID
	edges []int
	done  bool
}

// A cursor resumes bounded depth-first searches, rotating first hops after
// each complete candidate at the same depth. Each branch retains its DFS stack.
type routeCursor struct {
	mu                       sync.Mutex
	branches                 []relayBranch
	depth, branch, remaining int
}

func (r *routeCursor) next(p *topologyView, source, target PeerID, distance map[PeerID]int, work *int) []PeerID {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.branches == nil {
		r.depth = 2 // The first search adds at least one transit node.
		var key [3 * len(source)]byte
		copy(key[:], source[:])
		copy(key[len(source):], target[:])
		for _, first := range p.members[source].Links {
			if distance[first] <= 0 {
				continue
			}
			copy(key[2*len(source):], first[:])
			r.branches = append(r.branches, relayBranch{first: first, rank: sha256.Sum256(key[:])})
		}
		slices.SortFunc(r.branches, func(a, b relayBranch) int {
			if order := bytes.Compare(b.rank[:], a.rank[:]); order != 0 {
				return order
			}
			return comparePeer(a.first, b.first)
		})
	}
	for *work > 0 {
		if r.remaining == 0 {
			r.depth++
			if r.depth > min(maxCircuitNodes, len(p.members)) {
				r.branches = nil
				return nil
			}
			r.branch = 0
			for i := range r.branches {
				b := &r.branches[i]
				b.done = distance[b.first] > r.depth-2
				if !b.done {
					r.remaining++
				}
			}
			if r.remaining == 0 {
				continue
			}
		}
		b := &r.branches[r.branch]
		if !b.done {
			if path := b.nextPath(p, source, target, r.depth, distance, work); path != nil {
				r.branch = (r.branch + 1) % len(r.branches)
				return path
			}
			if !b.done {
				// This call used its edge budget partway through the branch.
				return nil
			}
			r.remaining--
		}
		r.branch = (r.branch + 1) % len(r.branches)
	}
	return nil
}

// nextPath resumes at the next unexamined edge of this first hop.
func (b *relayBranch) nextPath(p *topologyView, source, target PeerID, depth int, distance map[PeerID]int, work *int) []PeerID {
	if len(b.path) == 0 {
		(*work)--
		b.path = append(b.path, source, b.first)
		b.edges = append(b.edges, 0)
	}
	for len(b.edges) > 0 {
		top := len(b.edges) - 1
		links := p.members[b.path[top+1]].Links
		if b.edges[top] == len(links) {
			b.edges = b.edges[:top]
			b.path = b.path[:top+1]
			continue
		}
		if *work == 0 {
			return nil
		}
		(*work)--
		next := links[b.edges[top]]
		b.edges[top]++
		left := depth - len(b.path) - 1
		if next == target && left == 0 {
			return append(slices.Clone(b.path), next)
		}
		if hops, ok := distance[next]; ok && next != target && hops <= left && !slices.Contains(b.path, next) {
			b.path = append(b.path, next)
			b.edges = append(b.edges, 0)
		}
	}
	b.path = b.path[:0]
	b.done = true
	return nil
}

// relayDistances returns remaining hop counts for transit nodes that can reach
// the target, or nil when none of the source's neighbors can start a circuit.
func (p *topologyView) relayDistances(source, target PeerID) map[PeerID]int {
	if len(p.members[source].Links) == 0 || len(p.members[target].Links) == 0 {
		return nil
	}

	// Reverse distances prune branches that cannot reach the destination
	// within the remaining depth. Never route back through the origin.
	distance := map[PeerID]int{target: 0}
	queue := []PeerID{target}
	for len(queue) > 0 {
		peer := queue[0]
		queue = queue[1:]
		if distance[peer] >= maxCircuitNodes-2 {
			continue
		}
		for _, id := range p.members[peer].Links {
			if _, seen := distance[id]; !seen && id != source && p.members[id].Transit {
				distance[id] = distance[peer] + 1
				queue = append(queue, id)
			}
		}
	}
	// A relay route must start with a transit neighbor that can reach target.
	if !slices.ContainsFunc(p.members[source].Links, func(id PeerID) bool { return distance[id] > 0 }) {
		return nil
	}
	return distance
}

const (
	relayTrialInterval = time.Minute
	relayIdleTimeout   = 10 * time.Minute
)

// Keep outage recovery independent of the rate limit on speculative circuits.
func (n *Node) alternateRelayLocked(target PeerID, now time.Time) (trial []PeerID, fallback bool) {
	paths := n.peers[target]
	mode := n.peerPathModeLocked(target)
	if paths == nil || paths.cancelRecovery != nil || !mode.allowsRelay() {
		return nil, false
	}
	pair := n.pathCandidatesLocked(paths, false, nil)
	direct, relay := pair.direct, pair.relay
	automatic := n.policy.Load().automatic
	if direct == nil || direct.failures > 0 {
		if relay == nil {
			return nil, true
		}
		// Explicit topologies can maintain a second independent circuit.
		backup := !automatic && !slices.ContainsFunc(paths.sessions, func(s *session) bool {
			return s != relay && s.kind == "relay" && !s.closed.Load() && n.sessionAllowedLocked(s)
		})
		return nil, backup
	}

	// Both endpoints observe IP traffic. Elect one initiator for the
	// bidirectional circuit, then rotate first hops after failed trials.
	margin := relayMargin(direct.rtt)
	if mode != Auto || relay != nil || comparePeer(n.id, target) >= 0 || direct.rtt <= margin ||
		now.Before(paths.nextRelayTrial) || n.sessionCount >= n.o.MaxSessions {
		return nil, false
	}
	if !paths.hasRecentIPTraffic(now) {
		return nil, false
	}

	// Resume after the last peer in the current RTT order, wrapping to the fastest.
	paths.nextRelayTrial = now.Add(relayTrialInterval)
	previous := n.preferredSessionLocked(n.peers[paths.lastTrialHop], true, nil)
	compare := func(a, b *session) int {
		return cmp.Or(cmp.Compare(a.rtt, b.rtt), comparePeer(a.peer, b.peer))
	}
	var fastest, next *session
	for via, neighbor := range n.peers {
		if via == target {
			continue
		}
		first := n.preferredSessionLocked(neighbor, true, nil)
		if first == nil || first.failures > 0 || first.rtt == 0 || direct.rtt-first.rtt < margin {
			continue
		}
		if !automatic && !n.circuitAllowedLocked([]PeerID{n.id, via, target}) {
			continue
		}
		if fastest == nil || compare(first, fastest) < 0 {
			fastest = first
		}
		if previous != nil && compare(first, previous) > 0 && (next == nil || compare(first, next) < 0) {
			next = first
		}
	}
	next = cmp.Or(next, fastest)
	if next == nil {
		return nil, false
	}
	paths.lastTrialHop = next.peer
	return []PeerID{n.id, next.peer, target}, false
}

type relayReplacement struct {
	old, next *session
}

func (n *Node) retireRelayLocked(paths *peerPaths, s *session, now time.Time) bool {
	if s.lease == nil {
		return false
	}
	idle := now.Sub(s.ipIdleSince())
	// Only the initiator retires a replacement or its predecessor. Let both
	// directions converge and require a fresh Ping on the surviving circuit.
	if pair := paths.replacement; pair.next != nil {
		keep, retire := pair.next, pair.old
		if paths.active == pair.old {
			keep, retire = pair.old, pair.next
		}
		if s == retire && idle >= n.o.Probe.Interval && now.Sub(pair.next.registeredAt) >= n.o.Probe.Interval &&
			keep.failures == 0 && !keep.lastProbeSuccess.Before(pair.next.registeredAt) && n.usableLocked(keep) {
			return true
		}
	}
	if !s.lease.trial {
		return false
	}
	used := paths.active == s || !s.lastIPTraffic.IsZero()
	if idle/5 < n.o.Probe.Interval || used && idle < relayIdleTimeout {
		return false
	}
	direct := n.pathCandidatesLocked(paths, false, nil).direct
	if direct == nil || direct.rtt == 0 || direct.failures > 0 {
		return false
	}
	if used {
		if !s.sharesBinding(direct) {
			return false
		}
		// After idle retirement the next burst can try the fastest hop again.
		paths.nextRelayTrial = time.Time{}
		paths.lastTrialHop = PeerID{}
		return true
	}
	if idle < pathHoldDown {
		c := &paths.comparison
		if c.direct != direct || c.relay != s || c.stableRounds < pathDecisionRounds {
			return false
		}
	}
	paths.nextRelayTrial = now.Add(relayTrialInterval)
	return true
}

func (n *Node) canDialCircuit(path []PeerID) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	if !n.circuitAllowedLocked(path) {
		return false
	}
	paths := n.peers[path[len(path)-1]]
	if paths == nil {
		return true
	}
	for _, s := range paths.sessions {
		if !slices.Equal(s.path, path) || s.closed.Load() || !n.sessionAllowedLocked(s) {
			continue
		}
		// Only a reverse circuit can replace a live stream on the same route.
		if s.outgoing || s.failures == 0 || paths.cancelRecovery == nil {
			return false
		}
	}
	return true
}

func (n *Node) dialRelay(ctx context.Context, target PeerID, attempts int) error {
	n.mu.Lock()
	p := n.policy.Load()
	if !n.memberOf(p) || !n.peerPathModeLocked(target).allowsRelay() {
		n.mu.Unlock()
		return ErrPathPolicy
	}
	n.mu.Unlock()
	if p.automatic {
		search, cancel := context.WithTimeout(ctx, n.o.DialTimeout)
		var path []PeerID
		n.runLookup(search, netip.Addr{}, &target, func(reply lookupReply) bool { path = reply.path; return false })
		cancel()
		if !n.canDialCircuit(path) {
			return ErrPeerUnavailable
		}
		return n.startCircuit(ctx, path, false)
	}
	distance := p.relayDistances(n.id, target)
	if distance == nil {
		return ErrPeerUnavailable
	}
	n.mu.Lock()
	if n.policy.Load() != p {
		n.mu.Unlock()
		return ErrPathPolicy
	}
	cursor, resumed := n.routeCursors[target]
	if !resumed {
		cursor = &routeCursor{}
		n.routeCursors[target] = cursor
	}
	n.mu.Unlock()
	work := maxSearchEdges
	var last error
	for attempts > 0 && work > 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		path := cursor.next(p, n.id, target, distance, &work)
		if n.policy.Load() != p {
			return ErrPathPolicy
		}
		if path == nil {
			// A previous call may have spent its last attempt on the last
			// candidate. Start a fresh pass within this call's remaining budget.
			if resumed && work > 0 {
				resumed = false
				continue
			}
			break
		}
		resumed = false
		if !n.canDialCircuit(path) {
			continue
		}
		attempts--
		last = n.startCircuit(ctx, path, false)
		if last == nil {
			n.mu.Lock()
			if n.routeCursors[target] == cursor {
				delete(n.routeCursors, target)
			}
			n.mu.Unlock()
			return nil
		}
	}
	return errors.Join(ErrPeerUnavailable, last)
}
