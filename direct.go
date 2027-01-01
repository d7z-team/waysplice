package waysplice

import (
	"context"
	"errors"
	"slices"
	"time"
)

const directRetryDelay = 30 * time.Second

func (paths *peerPaths) endpointsChanged(now time.Time) {
	paths.lastPathChange = now
	paths.resetDirectProbes()
}

func (paths *peerPaths) resetDirectProbes() {
	paths.directProbeRevision++
	paths.directRetryAfter = time.Time{}
	paths.nextEndpoint = 0
}

func (n *Node) endpointsLocked(peer PeerID) []Endpoint {
	var learned []Endpoint
	if a := n.introductions.byPeer[peer]; time.Now().Before(a.authorizedUntil) {
		learned = a.Endpoints
	}
	eps := n.contactEndpoints(peer, learned)
	if n.peerPathModeLocked(peer) == StaticOnly {
		eps = slices.DeleteFunc(eps, func(ep Endpoint) bool { return !n.staticEndpoints[ep] })
	}
	return eps
}

func (n *Node) contactEndpoints(peer PeerID, learned []Endpoint) []Endpoint {
	if upstream := n.o.UpstreamPeer; upstream != (PeerID{}) {
		if peer != upstream {
			return nil
		}
		return slices.Clone(n.o.Auth.TrustedEndpoints)
	}
	eps := slices.Concat(n.policy.Load().members[peer].Endpoints, learned)
	seen := make(map[Endpoint]bool, len(eps))
	return slices.DeleteFunc(eps, func(ep Endpoint) bool {
		if seen[ep] {
			return true
		}
		seen[ep] = true
		return false
	})
}

// Put one candidate of each available transport and family first and return
// their count. Additional mappings share the same staggered dial budget.
func prioritizeDialCandidates(eps []Endpoint) int {
	placed := 0
	for _, network := range []string{"udp", "tcp"} {
		for _, ipv6 := range []bool{true, false} {
			for i := placed; i < len(eps); i++ {
				ep := eps[i]
				if ep.Network == network && ep.Address.Addr().Is6() == ipv6 {
					copy(eps[placed+1:], eps[placed:i])
					eps[placed] = ep
					placed++
					break
				}
			}
		}
	}
	return placed
}

// EndpointDialNeeded reports whether to redial a configured physical contact.
// Pass the last identity authenticated at that address. A preferred contact
// can displace an ordinary standby after successful authentication.
func (n *Node) EndpointDialNeeded(peer PeerID, ep Endpoint) bool {
	return n.contactDialNeeded(endpointDialKey{peer: peer, endpoint: ep})
}

// WebSocketDialNeeded checks a previously authenticated URL before retrying.
// DNS names share the standby budget of their transport across address families.
func (n *Node) WebSocketDialNeeded(peer PeerID, raw string) bool {
	contact := n.webSockets[raw]
	return contact != nil && n.contactDialNeeded(endpointDialKey{peer: peer, webSocket: contact})
}

func (n *Node) contactDialNeeded(key endpointDialKey) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	ep := key.endpoint
	mode := n.peerPathModeLocked(key.peer)
	if !n.contactAllowed(mode, ep, key.webSocket != nil) {
		return false
	}
	if key.webSocket == nil && n.o.UpstreamPeer != (PeerID{}) && !n.endpointAllowedLocked(ep.Network, ep.Address, false) {
		return false
	}
	matched, outgoing := n.directContactLocked(key, mode, true)
	return matched == nil && outgoing < maxDirectPerFamily
}

// directContactLocked returns a reusable connection or the number of
// outgoing slots unavailable to this contact.
func (n *Node) directContactLocked(key endpointDialKey, mode PathMode, outgoingOnly bool) (*session, int) {
	peer, ep := key.peer, key.endpoint
	kind, family := ep.Network, ep.Address.Addr().BitLen()
	if ws := key.webSocket; ws != nil {
		kind, family = ws.Scheme, ws.IP.BitLen()
	}
	static := key.webSocket != nil || n.staticEndpoints[ep]
	preferred := static && (mode == PreferStatic || mode == StaticOnly)
	match := func(paths *peerPaths) (*session, int) {
		outgoing := 0
		var inbound *session
		for _, s := range paths.sessions {
			if s.kind != kind || s.closed.Load() || !n.sessionAllowedLocked(s) {
				continue
			}
			// Only inbound QUIC can serve a known endpoint dial.
			if !s.outgoing {
				if !outgoingOnly && !preferred && s.q != nil && s.remoteEndpoint() == ep.Address {
					inbound = s
				}
				continue
			}
			if s.matchesContact(ep.Address, key.webSocket, static) {
				return s, 0
			}
			if preferred && paths.canReplaceDirect(s, mode) {
				continue
			}
			if family == 0 || s.contactEndpoint().Addr().BitLen() == family {
				outgoing++
			}
		}
		return inbound, outgoing
	}
	if peer != (PeerID{}) {
		if paths := n.peers[peer]; paths != nil {
			return match(paths)
		}
	} else {
		for _, paths := range n.peers {
			if s, _ := match(paths); s != nil {
				return s, 0
			}
		}
	}
	return nil, 0
}

// A healthy inbound TCP connection covers the sole listener at that IP.
// Multiple listeners in a family can represent distinct paths.
func (n *Node) probeCandidatesLocked(peer PeerID, eps []Endpoint, failed bool) []Endpoint {
	mode := n.peerPathModeLocked(peer)
	listeners := make(map[int]int)
	for _, ep := range eps {
		if ep.Network == "tcp" {
			listeners[ep.Address.Addr().BitLen()]++
		}
	}
	var candidates []Endpoint
	for _, ep := range eps {
		ip := ep.Address.Addr()
		if ep.Network == "udp" && n.transports[ip.Is6()] == nil {
			continue
		}
		matched, outgoing := n.directContactLocked(endpointDialKey{peer: peer, endpoint: ep}, mode, false)
		if matched != nil || !failed && outgoing >= maxDirectPerFamily {
			continue
		}
		preferred := mode == PreferStatic && n.staticEndpoints[ep]
		if !preferred && ep.Network == "tcp" && listeners[ip.BitLen()] == 1 && slices.ContainsFunc(n.peers[peer].sessions, func(s *session) bool {
			return s.kind == "tcp" && !s.outgoing && s.endpoint.Addr() == ip &&
				s.healthy() && !s.closed.Load() && n.sessionAllowedLocked(s)
		}) {
			continue
		}
		candidates = append(candidates, ep)
	}
	return candidates
}

// A fresh source or new remote endpoint can make a previously idle family reachable.
func (n *Node) probeIPv6Locked(paths *peerPaths, now time.Time) {
	s := paths.active
	if s == nil || !n.usableLocked(s) || !s.pathModeLocked().allowsDirect() {
		return
	}
	// An existing IPv6 path can still belong to a previous prefix.
	for _, ep := range n.probeCandidatesLocked(s.peer, n.endpointsLocked(s.peer), false) {
		if ep.Address.Addr().Is6() {
			n.scheduleAlternateLocked(s, now, alternateIPv6)
			return
		}
	}
}

func (n *Node) probeDirect(ctx context.Context, peer PeerID, probe alternateProbe) {
	reverse := probe == reverseUDP
	n.mu.Lock()
	paths := n.peers[peer]
	now := time.Now()
	if paths == nil || !n.peerPathModeLocked(peer).allowsDirect() {
		n.mu.Unlock()
		return
	}
	recovering := paths.cancelRecovery != nil
	cooling := !recovering && now.Before(paths.directRetryAfter)
	if reverse && (recovering || slices.ContainsFunc(paths.sessions, func(s *session) bool {
		return s.q != nil && s.failures == 0 && !s.closed.Load() && n.sessionAllowedLocked(s)
	})) {
		n.mu.Unlock()
		return
	}
	direct := n.preferredSessionLocked(paths, true, nil)
	failed := direct != nil && direct.failures > 0
	known := now.Before(n.introductions.byPeer[peer].authorizedUntil)
	eps := n.endpointsLocked(peer)
	candidates := n.probeCandidatesLocked(peer, eps, failed)
	if probe == alternateIPv6 {
		candidates = slices.DeleteFunc(candidates, func(ep Endpoint) bool { return !ep.Address.Addr().Is6() })
	}
	prioritizeDialCandidates(candidates)
	start, revision := paths.nextEndpoint, paths.directProbeRevision
	// During UDP loss, try an advertised TCP listener before another UDP mapping.
	if !reverse && direct != nil && direct.q != nil && direct.ipDegraded() {
		for i, ep := range candidates {
			if ep.Network == "tcp" {
				candidates[0], candidates[i] = candidates[i], candidates[0]
				break
			}
		}
	}
	n.mu.Unlock()

	for i := range candidates {
		index := (start + i) % len(candidates)
		// Denied candidates can leave the last actual failure short of the end.
		if index == 0 && cooling {
			return
		}
		ep := candidates[index]
		if reverse && ep.Network != "udp" {
			continue
		}
		_, err := n.dialEndpoint(ctx, peer, ep, false)
		if err == errOutboundEndpointDenied {
			continue
		}
		if err == nil || errors.Is(err, ErrPathPolicy) || ctx.Err() != nil {
			return
		}
		if !reverse && ep.Network == "udp" && n.retryUDPAfterRendezvous(ctx, peer, ep, eps, probe) {
			return
		}
		n.mu.Lock()
		if !recovering && ctx.Err() == nil && paths.directProbeRevision == revision {
			paths.nextEndpoint = (index + 1) % len(candidates)
			if !reverse || len(candidates) == 1 {
				paths.directRetryAfter = time.Now().Add(directRetryDelay)
			}
		}
		n.mu.Unlock()
		return
	}
	if reverse || probe == alternateIPv6 {
		return
	}
	if recovering && failed {
		ep := Endpoint{direct.kind, direct.contactEndpoint()}
		if direct.q != nil {
			n.retryUDPAfterRendezvous(ctx, peer, ep, eps, probe)
		} else if direct.webSocket != nil {
			_, _ = n.dialContact(ctx, endpointDialKey{peer: peer, webSocket: direct.webSocket}, false)
		} else if direct.outgoing {
			_, _ = n.dialEndpoint(ctx, peer, ep, false)
		}
	} else if direct == nil && len(candidates) == 0 && (!known || recovering) {
		_, _ = n.dialDirect(ctx, peer)
	}
}

// Prefer a newly learned NAT mapping. The failed endpoint may also work once
// both peers have opened their UDP filters.
func (n *Node) retryUDPAfterRendezvous(ctx context.Context, peer PeerID, failed Endpoint, previous []Endpoint, probe alternateProbe) bool {
	if ctx.Err() != nil {
		return false
	}
	round := n.rendezvous(ctx, peer)
	var retry Endpoint
	n.mu.Lock()
	if paths := n.peers[peer]; paths != nil && paths.cancelRecovery != nil {
		retry = failed
	}
	n.mu.Unlock()
	for _, ep := range round.endpoints {
		if n.outboundUDP(ep) == nil || probe == alternateIPv6 && !ep.Address.Addr().Is6() {
			continue
		}
		if !slices.Contains(previous, ep) {
			retry = ep
			break
		}
		if ep == failed {
			retry = ep
		}
	}
	if !retry.Valid() {
		return false
	}
	_, err := n.dialEndpoint(ctx, peer, retry, false)
	return err == nil
}
