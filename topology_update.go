package waysplice

import (
	"context"
	"maps"
	"slices"
	"time"

	"gopkg.d7z.net/waysplice/internal/cms"
	"gopkg.d7z.net/waysplice/internal/revocation"
)

// ApplyTopology installs a private copy of the complete host-approved view.
// An invalid view leaves the current one in place. A valid view can withdraw
// the local member, in which case it succeeds and ControlStatus().Ready is false.
// Like Revalidate, it waits for pending grant writes after committing the view.
func (n *Node) ApplyTopology(ctx context.Context, t Topology) error {
	p, err := t.compile(n.Cluster(), n.id)
	if err != nil {
		return err
	}
	return n.updatePolicy(ctx, p, nil)
}

// Revalidate reapplies the host's current chain decisions to local credentials,
// sessions and instance conflict claims. It also rechecks cached introductions.
// New admissions fail with ErrPolicyUpdating during review. Cancellation before
// commit leaves this review unapplied.
// After commit it waits for grant frames admitted under the previous policy to
// finish writing or reach their handshake deadline, even if ctx is canceled.
// ControlStatus, Paths and InspectIP report the outcome.
func (n *Node) Revalidate(ctx context.Context) error {
	n.revocations.Recheck()
	return n.updatePolicy(ctx, nil, nil)
}

func (n *Node) updatePolicy(ctx context.Context, next *topologyView, replacement *credentials) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-n.ctx.Done():
		return ErrNodeClosed
	case n.policyWriter <- struct{}{}:
	}
	defer func() { <-n.policyWriter }()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(n.ctx, cancel)
	defer stop()
	if replacement != nil {
		n.revocations.Recheck()
	}
	pendingGrants, err := n.reviewAndCommitPolicy(ctx, next, replacement)
	if err != nil {
		return err
	}
	n.enforcePathPolicy()
	for _, done := range pendingGrants {
		<-done
	}
	return nil
}

// The admission gate covers the snapshot through commit. Waiting for old
// grant writes happens after it opens so new-policy handshakes can proceed.
func (n *Node) reviewAndCommitPolicy(ctx context.Context, next *topologyView, replacement *credentials) ([]chan struct{}, error) {
	n.mu.Lock()
	n.reviewing.Store(true)
	defer n.reviewing.Store(false)
	old, creds := n.policy.Load(), n.cred.Load()
	// Review blocks new introductions, but pruning and dial updates can continue.
	records := make([][]byte, 0, len(n.introductions.byPeer))
	for _, intro := range n.introductions.byPeer {
		records = append(records, intro.record)
	}
	conflicts := maps.Clone(n.conflicts)
	sessions := n.sessionListLocked()
	n.mu.Unlock()
	p := next
	if p == nil {
		// A new snapshot pointer invalidates authorizations in flight.
		view := *old
		p = &view
	}
	// A valid view may withdraw the local member. A zero deadline marks
	// current credentials unusable while the new topology takes effect.
	if replacement != nil {
		creds = replacement
		if err := n.checkControlCapacity(p, creds); err != nil {
			return nil, err
		}
	}
	ctx = revocation.WithReviewBudget(ctx)
	end, err := n.credentialDeadline(ctx, p, creds)
	if replacement != nil && err != nil {
		return nil, err
	}
	if after, local := p.members[n.id]; next != nil && local && replacement == nil {
		before, existed := old.members[n.id]
		if !existed || next.automatic != old.automatic || next.multicast != old.multicast ||
			!slices.Equal(before.RoutedPrefixes, after.RoutedPrefixes) || !slices.Equal(before.Endpoints, after.Endpoints) ||
			!slices.Equal(before.AnycastIPs, after.AnycastIPs) || !slices.Equal(before.MulticastGroups, after.MulticastGroups) {
			if err := n.checkControlCapacity(next, creds); err != nil {
				return nil, err
			}
		}
	}
	deadlines := make(map[*session]time.Time, len(sessions))
	for _, s := range sessions {
		if !creds.coversGrant(s.localIdentity) {
			continue
		}
		d, err := s.authorizationDeadline(ctx, p)
		if err == nil && p.acceptsIdentity(s.remoteIdentity) {
			deadlines[s] = d
		}
	}
	introDeadlines := make(map[PeerID]time.Time, len(records))
	for _, record := range records {
		identity, checked, err := n.verifyIntroduction(ctx, p, cms.Object{DER: record}, nil)
		if err == nil && p.acceptsIdentity(identity) {
			introDeadlines[identity.ID] = checked.authorizedUntil
		}
	}
	n.verifyConflictClaims(ctx, p, conflicts)
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.ctx.Err() != nil {
		return nil, ErrNodeClosed
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if replacement != nil && !time.Now().Before(end) {
		return nil, ErrPathPolicy
	}
	n.applyConflictClaimsLocked(p, conflicts)
	for peer, paths := range n.peers {
		if next != nil && !slices.Equal(old.members[peer].Endpoints, next.members[peer].Endpoints) {
			paths.endpointsChanged(time.Now())
		}
		for _, s := range paths.sessions {
			s.until = deadlines[s]
			if hold, ok := n.conflicts[s.peer]; ok && hold.selected && hold.keep == s.instance && time.Now().Before(s.until) && !s.closed.Load() {
				delete(n.conflicts, s.peer)
			}
		}
	}
	updated := *creds
	updated.until = end
	n.cred.Store(&updated)
	n.policy.Store(p)
	if call := n.topologyQueries.active; call != nil {
		call.cancel()
		n.topologyQueries.active = nil
	}
	n.introductions.applyReview(introDeadlines, old, p)
	if next != nil {
		clear(n.routeCursors)
		maps.DeleteFunc(n.observations, func(source observer, _ observation) bool {
			return !n.peerPathModeLocked(source.peer).allowsDirect()
		})
		n.shaper.setRate(n.ctx, p.members[n.id].BytesPerSecond)
	}
	return slices.Collect(maps.Keys(n.grantWrites)), nil
}
