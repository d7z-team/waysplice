package waysplice

import (
	"hash/maphash"
	"net/netip"
	"slices"
	"time"

	"gopkg.d7z.net/waysplice/pki"
)

// importedPrefix intersects the signed advertisement with local import rules.
func (intro *learnedIntroduction) importedPrefix(p *topologyView, dst netip.Addr, mode PathMode, now time.Time) netip.Prefix {
	if !intro.active(mode, now) {
		return netip.Prefix{}
	}
	if p.cluster.InAnycastPool(dst) {
		if slices.Contains(intro.AnycastIPs, dst) {
			return netip.PrefixFrom(dst, dst.BitLen())
		}
		return netip.Prefix{}
	}
	if !isTunnelUnicast(dst) || p.cluster.Subnet(dst).IsValid() {
		return netip.Prefix{}
	}
	best := longestPrefix(dst, intro.RoutedPrefixes)
	if !best.IsValid() {
		return best
	}
	for _, r := range p.accept {
		if r.Prefix.Bits() <= best.Bits() && r.Prefix.Contains(best.Addr()) {
			return best
		}
	}
	// A pinned import may select a subnet of this gateway's advertisement.
	if r := p.importRoute(dst); r.Via.IsValid() && (r.Via == intro.IPv4 || r.Via == intro.IPv6) {
		return r.Prefix
	}
	return netip.Prefix{}
}

func (n *Node) importsAddressLocked(peer PeerID, addr netip.Addr) bool {
	p := n.policy.Load()
	if !p.automatic {
		return false
	}
	intro := n.introductions.byPeer[peer]
	return intro.importedPrefix(p, addr, n.peerPathOverrides[peer], time.Now()).IsValid()
}

// groupRecipients has already classified dst and checked the local group policy.
func (intro *learnedIntroduction) subscribesToGroup(dst netip.Addr, mode PathMode, now time.Time) bool {
	if !intro.active(mode, now) {
		return false
	}
	if !dst.IsMulticast() || dst == allHosts || dst == allNodes {
		return true
	}
	return (dst.Is4() || dst.As16()[1]&15 != 1) && slices.Contains(intro.MulticastGroups, dst)
}

// LocalAnycastIPs returns this node's enabled service addresses covered by its grant.
func (n *Node) LocalAnycastIPs() []netip.Addr {
	return n.policy.Load().members[n.id].authorizedVIPs(n.cred.Load().identity)
}

func (m Member) authorizedVIPs(id pki.Identity) []netip.Addr {
	var out []netip.Addr
	for _, vip := range m.AnycastIPs {
		if slices.Contains(id.AnycastIPs, vip) {
			out = append(out, vip)
		}
	}
	return out
}

// DownstreamGateway reports the matching local rule and one eligible gateway,
// or a zero peer if none is known. It performs no network I/O. Individual flows
// may use different gateways. ObserveTransmit reports the peer for each attempt.
func (n *Node) DownstreamGateway(dst netip.Addr) (ImportedRoute, PeerID) {
	n.mu.Lock()
	defer n.mu.Unlock()
	rule := n.policy.Load().importRoute(dst)
	if !rule.Prefix.IsValid() {
		return rule, PeerID{}
	}
	now := time.Now()
	if rule.Via.IsValid() {
		return rule, n.inspectPinnedGatewayLocked(rule.Via, dst, now)
	}
	id, _ := n.selectGatewayLocked(flowKey{innerPacket: innerPacket{destination: dst}}, now, true)
	return rule, id
}

func (n *Node) inspectPinnedGatewayLocked(via, dst netip.Addr, now time.Time) PeerID {
	id := n.introductions.byAddress[via]
	intro := n.introductions.byPeer[id]
	ip := innerPacket{source: n.Addresses().ForIP(dst), destination: dst}
	if prefix, _ := n.gatewayPathLocked(id, &intro, ip, now); prefix.IsValid() {
		return id
	}
	return PeerID{}
}

// Packet authorization checks the pinned advertisement against the actual
// session. Selecting another session here would recurse into authorization.
func (n *Node) pinnedGatewayLocked(via, dst netip.Addr) PeerID {
	peer := n.introductions.byAddress[via]
	intro := n.introductions.byPeer[peer]
	now := time.Now()
	if (intro.IPv4 == via || intro.IPv6 == via) && intro.active(n.peerPathOverrides[peer], now) &&
		!now.Before(intro.retryAfter) && longestPrefix(dst, intro.RoutedPrefixes).IsValid() {
		return peer
	}
	return PeerID{}
}

var routeSeed = maphash.MakeSeed()

type gatewayCandidate struct {
	peer  PeerID
	cost  time.Duration
	state string
}

// A signed route may arrive before its session grant. Allow cold dialing, but
// skip peers whose established paths cannot carry this packet.
func (n *Node) gatewayPathLocked(peer PeerID, intro *learnedIntroduction, ip innerPacket, now time.Time) (netip.Prefix, *session) {
	if now.Before(intro.retryAfter) {
		return netip.Prefix{}, nil
	}
	cfg := n.policy.Load()
	prefix := intro.importedPrefix(cfg, ip.destination, n.peerPathOverrides[peer], now)
	if !prefix.IsValid() {
		return netip.Prefix{}, nil
	}
	paths := n.peers[peer]
	s := n.preferredSessionLocked(paths, false, nil)
	if s == nil {
		if _, mode := n.peerPathModesLocked(peer, intro.Addresses); mode == Blocked || n.deliveryTargetLocked(peer).suspended {
			return netip.Prefix{}, nil
		}
		return prefix, nil
	}
	if !cfg.grantCoversAddress(&s.localIdentity, ip.source) || !cfg.grantCoversAddress(&s.remoteIdentity, ip.destination) {
		s = n.preferredSessionLocked(paths, false, &ip)
		if s == nil {
			return netip.Prefix{}, nil
		}
	}
	return prefix, s
}

func (n *Node) gatewayCandidatesLocked(ip innerPacket, now time.Time, candidates []gatewayCandidate) ([]gatewayCandidate, int) {
	if !ip.source.IsValid() {
		ip.source = n.Addresses().ForIP(ip.destination)
	}
	bits := -1
	for peer, intro := range n.introductions.byPeer {
		prefix, s := n.gatewayPathLocked(peer, &intro, ip, now)
		if !prefix.IsValid() || prefix.Bits() < bits {
			continue
		}
		if prefix.Bits() > bits {
			bits = prefix.Bits()
			candidates = candidates[:0]
		}
		c := gatewayCandidate{peer: peer}
		switch {
		case s != nil && !s.healthy():
			c.state = "degraded"
		case s == nil || s.rtt == 0:
			c.state = "unmeasured"
		default:
			c.cost = s.smoothedCost()
		}
		candidates = append(candidates, c)
	}
	return candidates, bits
}

// Compare every candidate with the same minimum. Pairwise near ties are
// not transitive and would make selection depend on map iteration order.
func rankGateways(candidates []gatewayCandidate) (measured, unmeasured bool) {
	var best time.Duration
	for _, c := range candidates {
		unmeasured = unmeasured || c.state == "unmeasured"
		if c.cost > 0 && (best == 0 || c.cost < best) {
			best = c.cost
		}
	}
	for i := range candidates {
		c := &candidates[i]
		if c.cost > 0 {
			c.state = "preferred"
			if significantGain(c.cost, best) {
				c.state = "standby"
			}
		}
	}
	return best != 0, unmeasured
}

func (n *Node) selectGatewayLocked(key flowKey, now time.Time, useQuality bool) (PeerID, int) {
	var buf [8]gatewayCandidate
	candidates, bits := n.gatewayCandidatesLocked(key.innerPacket, now, buf[:0])
	switch len(candidates) {
	case 0:
		return PeerID{}, bits
	case 1:
		return candidates[0].peer, bits
	}
	return chooseGateway(candidates, key, useQuality), bits
}

// Diagnostics use the same ranked candidates for both the gateway and the path list.
func chooseGateway(candidates []gatewayCandidate, key flowKey, useQuality bool) PeerID {
	var tier string
	if useQuality {
		measured, unmeasured := rankGateways(candidates)
		switch {
		// Only new flows, never diagnostic lookups, sample unknown paths.
		case unmeasured && (!measured || key.source.IsValid() && maphash.Comparable(routeSeed, key)%16 == 0):
			tier = "unmeasured"
		case measured:
			tier = "preferred"
		default:
			tier = "degraded"
		}
	}
	var best PeerID
	var rank uint64
	for _, c := range candidates {
		if useQuality && c.state != tier {
			continue
		}
		h := maphash.Comparable(routeSeed, struct {
			Flow flowKey
			Peer PeerID
		}{key, c.peer})
		if best == (PeerID{}) || h > rank {
			best, rank = c.peer, h
		}
	}
	return best
}
