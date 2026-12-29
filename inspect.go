package waysplice

import (
	"cmp"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"net/netip"
	"slices"
	"time"

	"gopkg.d7z.net/waysplice/pki"
)

// IPObservation describes a local fact about an address. Unknown fields are zero.
// Source distinguishes topology, session, introduction and conflict.
// LastSeen on a signed introduction is a local receipt time, not a liveness check.
type IPObservation struct {
	Addresses               pki.Addresses
	Peer                    PeerID
	Instance                InstanceID
	Match                   string // primary, anycast or routed
	Prefix                  netip.Prefix
	Source, Decision        string
	NodeSHA256, GrantSHA256 string
	Usage                   x509.ExtKeyUsage
	FirstSeen, LastSeen     time.Time
	Transport               string
	Circuit                 []PeerID       // End-to-end relay path observed on this node.
	Advertised              []Endpoint     // Endpoints disclosed in a verified introduction.
	Endpoint                netip.AddrPort // Locally observed direct path, when available.
	// RouteState marks a local VIP or a remote candidate for new flows.
	// RouteCost includes latency, jitter and loss. Zero means no usable sample.
	RouteState string        `json:",omitempty"` // local, preferred, standby, unmeasured or degraded
	RouteCost  time.Duration `json:",omitempty"`
}

const (
	evidenceLifetime = 10 * time.Minute
	sessionSource    = "session"
	rejectedInstance = "instance conflict"
)

type claimObservation struct {
	IPObservation
	vips   []netip.Addr
	routes []netip.Prefix
}

func (w instanceClaim) observation(source, decision string) claimObservation {
	node, grant := sha256.Sum256(w.node[0].Raw), sha256.Sum256(w.chain[0].Raw)
	o := IPObservation{
		Addresses: w.identity.Addresses, Peer: w.identity.ID, Instance: w.instance,
		NodeSHA256: hex.EncodeToString(node[:]), GrantSHA256: hex.EncodeToString(grant[:]),
		Usage: w.usage, Source: source, Decision: decision,
	}
	return claimObservation{o, w.identity.AnycastIPs, w.identity.RoutedPrefixes}
}

func (s *session) observation(decision string) claimObservation {
	o := s.handshakeClaim().observation(sessionSource, decision)
	o.Circuit = s.path
	o.Transport, o.Endpoint = s.kind, s.remoteEndpoint()
	o.FirstSeen, o.LastSeen = s.registeredAt, cmp.Or(s.lastProbeSuccess, s.registeredAt)
	return o
}

func (intro *learnedIntroduction) observation(peer PeerID, decision string) claimObservation {
	o := IPObservation{
		Addresses: intro.Addresses, Peer: peer, Instance: intro.Instance,
		NodeSHA256: hex.EncodeToString(intro.signer.node[:]), GrantSHA256: hex.EncodeToString(intro.signer.grant[:]),
		Usage: x509.ExtKeyUsageCodeSigning, Source: "introduction", Decision: decision,
		FirstSeen: intro.firstSeen, LastSeen: intro.lastSeen, Advertised: intro.Endpoints,
	}
	return claimObservation{o, intro.AnycastIPs, intro.RoutedPrefixes}
}

// Only the compact history expires. A live admission hold is independent of it.
func (n *Node) recordObservationLocked(o claimObservation) {
	now := time.Now()
	n.evidence = slices.DeleteFunc(n.evidence, func(e claimObservation) bool { return now.Sub(e.LastSeen) > evidenceLifetime })
	for i := range n.evidence {
		e := &n.evidence[i]
		if e.Peer == o.Peer && e.Instance == o.Instance && e.NodeSHA256 == o.NodeSHA256 && e.GrantSHA256 == o.GrantSHA256 && e.Usage == o.Usage && e.Source == o.Source && e.Decision == o.Decision {
			o.FirstSeen = e.FirstSeen
			n.evidence = slices.Delete(n.evidence, i, i+1)
			break
		}
	}
	if o.FirstSeen.IsZero() {
		o.FirstSeen = now
	}
	o.LastSeen = now
	if len(n.evidence) >= 256 {
		n.evidence = slices.Delete(n.evidence, 0, 1)
	}
	n.evidence = append(n.evidence, o)
}

// InspectIP returns a local snapshot of configured grants, verified
// introductions, paths and recent rejected claims for an overlay address.
// It performs no network I/O and does not authorize a discovered route.
func (n *Node) InspectIP(ip netip.Addr) []IPObservation {
	if !isTunnelUnicast(ip) {
		return nil
	}
	n.mu.Lock()
	cfg := n.policy.Load()
	now := time.Now()
	match := "routed"
	if cfg.cluster.InAnycastPool(ip) {
		match = "anycast"
	} else if cfg.cluster.Subnet(ip).IsValid() {
		match = "primary"
	}
	host := netip.PrefixFrom(ip, ip.BitLen())
	prefixFor := func(pair pki.Addresses, vips []netip.Addr, routes []netip.Prefix) netip.Prefix {
		if match == "routed" {
			return longestPrefix(ip, routes)
		}
		if ip == pair.IPv4 || ip == pair.IPv6 || match == "anycast" && slices.Contains(vips, ip) {
			return host
		}
		return netip.Prefix{}
	}
	var rows []IPObservation
	add := func(o IPObservation, prefix netip.Prefix) {
		o.Match, o.Prefix = match, prefix
		o.Circuit = slices.Clone(o.Circuit)
		o.Advertised = slices.Clone(o.Advertised)
		rows = append(rows, o)
	}
	for id, m := range cfg.members {
		prefix := prefixFor(m.addresses(), m.AnycastIPs, m.RoutedPrefixes)
		if !prefix.IsValid() {
			continue
		}
		o := IPObservation{Addresses: m.addresses(), Peer: id, Source: "topology", Decision: "configured"}
		if id == n.id {
			o.Instance = n.instance
			if match == "anycast" && slices.Contains(n.cred.Load().identity.AnycastIPs, ip) {
				o.RouteState = "local"
			}
		}
		add(o, prefix)
	}
	for _, paths := range n.peers {
		for _, s := range paths.sessions {
			id := &s.remoteIdentity
			prefix := prefixFor(id.Addresses, id.AnycastIPs, id.RoutedPrefixes)
			if prefix.IsValid() && !s.closed.Load() && n.sessionAllowedLocked(s) {
				add(s.observation("accepted").IPObservation, prefix)
			}
		}
	}
	var ranked map[PeerID]gatewayCandidate
	rule := cfg.importRoute(ip)
	if cfg.automatic && (match == "anycast" || rule.Prefix.IsValid() && !rule.Via.IsValid()) {
		candidates, _ := n.gatewayCandidatesLocked(innerPacket{destination: ip}, now, nil)
		rankGateways(candidates)
		ranked = make(map[PeerID]gatewayCandidate, len(candidates))
		for _, candidate := range candidates {
			ranked[candidate.peer] = candidate
		}
	}
	for peer, intro := range n.introductions.byPeer {
		prefix := prefixFor(intro.Addresses, intro.AnycastIPs, intro.RoutedPrefixes)
		if prefix.IsValid() && now.Before(intro.authorizedUntil) {
			o := intro.observation(peer, "discovered")
			c := ranked[peer]
			o.RouteState, o.RouteCost = c.state, c.cost
			add(o.IPObservation, prefix)
		}
	}
	for _, e := range n.evidence {
		if now.Sub(e.LastSeen) <= evidenceLifetime {
			if prefix := prefixFor(e.Addresses, e.vips, e.routes); prefix.IsValid() {
				add(e.IPObservation, prefix)
			}
		}
	}
	for _, c := range n.conflicts {
		if c.confirmedAt.IsZero() {
			continue
		}
		for _, w := range c.claims {
			prefix := prefixFor(w.identity.Addresses, w.identity.AnycastIPs, w.identity.RoutedPrefixes)
			if !prefix.IsValid() {
				continue
			}
			decision := "held out"
			if w.instance == c.keep {
				decision = "retained"
				if c.selected {
					decision = "selected"
				}
			}
			o := w.observation("conflict", decision)
			o.FirstSeen, o.LastSeen = c.since, c.confirmedAt
			add(o.IPObservation, prefix)
		}
	}
	n.mu.Unlock()
	slices.SortFunc(rows, func(a, b IPObservation) int {
		return cmp.Or(comparePeer(a.Peer, b.Peer), cmp.Compare(a.Source, b.Source), cmp.Compare(a.Decision, b.Decision), a.FirstSeen.Compare(b.FirstSeen), cmp.Compare(a.GrantSHA256, b.GrantSHA256), cmp.Compare(a.NodeSHA256, b.NodeSHA256))
	})
	return rows
}
