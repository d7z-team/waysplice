package waysplice

import (
	"bytes"
	"crypto/sha256"
	"maps"
	"net/netip"
	"slices"
	"time"

	"gopkg.d7z.net/waysplice/pki"
)

type introductionSigner struct {
	node, grant [sha256.Size]byte
}

type learnedIntroduction struct {
	introduction
	record              []byte
	retryAfter          time.Time // Route selection cooldown after failed path establishment.
	authorizedUntil     time.Time
	signer              introductionSigner
	firstSeen, lastSeen time.Time
}

func (intro *learnedIntroduction) active(mode PathMode, now time.Time) bool {
	return mode != Blocked && now.Before(intro.authorizedUntil)
}

type introductionSource struct {
	peer     PeerID
	instance InstanceID
}

type retiredIntroduction struct {
	revision uint64
	digest   [sha256.Size]byte
	until    time.Time
}

// All indexes are protected by Node.mu. A physical endpoint may be
// shared, while a certified primary address has only one current owner.
type introductionIndex struct {
	byPeer     map[PeerID]learnedIntroduction
	byAddress  map[netip.Addr]PeerID
	byEndpoint map[Endpoint]map[PeerID]time.Time
	retired    map[introductionSource]retiredIntroduction
}

// Return the newest revision of the requested instance through intro.
// A live lookup may pass a different instance to the dialer, but only an
// authenticated session can replace an active binding across instances.
func (n *Node) cacheIntroduction(p *topologyView, identity pki.Identity, intro *learnedIntroduction, live bool) bool {
	peer := identity.ID
	n.mu.Lock()
	defer n.mu.Unlock()
	now := time.Now()
	if n.reviewing.Load() || n.policy.Load() != p || n.peerPathOverrides[peer] == Blocked || !now.Before(intro.authorizedUntil) {
		return false
	}
	bound := n.deliveryTargetLocked(peer).instance
	if peer == n.id {
		bound = n.instance
	}
	if n.addressConflictLocked(identity) {
		n.recordObservationLocked(intro.observation(peer, "address conflict"))
		return false
	}
	if bound != (InstanceID{}) && bound != intro.Instance {
		n.recordObservationLocked(intro.observation(peer, "instance mismatch"))
		return false
	}
	if peer == n.id {
		return false
	}
	idx := &n.introductions
	old, known := idx.byPeer[peer]
	active := now.Before(old.authorizedUntil)
	switch {
	case !active:
		if known {
			idx.remove(peer, old)
		}
		if !idx.permitsRevision(peer, intro, now) {
			return false
		}
		delete(idx.retired, introductionSource{peer, intro.Instance})
	case old.Instance != intro.Instance:
		n.recordObservationLocked(intro.observation(peer, "different signed instance"))
		return live && idx.permitsRevision(peer, intro, now)
	case intro.Revision < old.Revision:
		*intro = old
		return true
	case intro.Revision == old.Revision:
		if !bytes.Equal(old.record, intro.record) {
			return false
		}
		if !old.authorizedUntil.Equal(intro.authorizedUntil) {
			old.authorizedUntil = intro.authorizedUntil
			idx.store(peer, old)
		}
		return true
	}

	sameEndpoints := slices.Equal(old.Endpoints, intro.Endpoints)
	sameSigner := active && old.signer == intro.signer
	if sameSigner {
		intro.firstSeen = old.firstSeen
	}
	paths := n.peers[peer]
	switch {
	case !sameEndpoints:
		if active {
			idx.unindex(peer, old)
		}
		if paths != nil {
			paths.endpointsChanged(now)
		}
		for _, ep := range old.Endpoints {
			if ep.Network == "udp" && n.deniedUDP[ep.Address].peer == peer && !slices.Contains(intro.Endpoints, ep) {
				delete(n.deniedUDP, ep.Address)
			}
		}
	case sameSigner:
		intro.retryAfter = old.retryAfter
	case paths != nil:
		// Credential rotation invalidates pending dials without waking idle paths.
		paths.resetDirectProbes()
	}
	idx.store(peer, *intro)
	if !sameSigner || !sameEndpoints {
		n.wakeKeepaliveLocked(intro.IPv4, intro.IPv6)
	}
	if !sameEndpoints && paths != nil && slices.ContainsFunc(intro.Endpoints, func(ep Endpoint) bool {
		return ep.Address.Addr().Is6() && !slices.Contains(old.Endpoints, ep)
	}) {
		n.probeIPv6Locked(paths, now)
	}
	return true
}

func (idx *introductionIndex) permitsRevision(peer PeerID, intro *learnedIntroduction, now time.Time) bool {
	v, ok := idx.retired[introductionSource{peer, intro.Instance}]
	return !ok || !now.Before(v.until) || intro.Revision > v.revision ||
		intro.Revision == v.revision && sha256.Sum256(intro.record) == v.digest
}

func (idx *introductionIndex) store(peer PeerID, intro learnedIntroduction) {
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

func (idx *introductionIndex) applyReview(deadlines map[PeerID]time.Time, before, after *topologyView) {
	for id, old := range idx.byPeer {
		until, ok := deadlines[id]
		if !ok || idx.byAddress[old.IPv4] != id || idx.byAddress[old.IPv6] != id {
			idx.remove(id, old)
			continue
		}
		if !old.retryAfter.IsZero() && !slices.Equal(before.members[id].Endpoints, after.members[id].Endpoints) {
			old.retryAfter = time.Time{}
		} else if old.authorizedUntil.Equal(until) {
			continue
		}
		old.authorizedUntil = until
		idx.store(id, old)
	}
}

func (idx *introductionIndex) prune(now time.Time) {
	maps.DeleteFunc(idx.retired, func(_ introductionSource, entry retiredIntroduction) bool {
		return !now.Before(entry.until)
	})
	for peer, intro := range idx.byPeer {
		if !now.Before(intro.authorizedUntil) {
			idx.remove(peer, intro)
		}
	}
}

func (idx *introductionIndex) remove(peer PeerID, old learnedIntroduction) {
	// Authorization can lapse before an older signed record expires.
	until := old.lastSeen.Add(introductionLifetime + introductionClockSkew)
	if time.Now().Before(until) {
		if idx.retired == nil {
			idx.retired = make(map[introductionSource]retiredIntroduction)
		}
		idx.retired[introductionSource{peer, old.Instance}] = retiredIntroduction{old.Revision, sha256.Sum256(old.record), until}
	}
	delete(idx.byPeer, peer)
	idx.unindex(peer, old)
}

func (idx *introductionIndex) unindex(peer PeerID, old learnedIntroduction) {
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
