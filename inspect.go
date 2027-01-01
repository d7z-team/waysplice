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
	return n.inspectIP(ip, false).Observations
}

// DestinationStatus describes an address and its established paths. Owner
// identifies a primary address. Route and Gateway describe a downstream match.
type DestinationStatus struct {
	Owner        PeerID
	Route        ImportedRoute
	Gateway      PeerID
	Observations []IPObservation
	Paths        []DestinationPath
	// LastLookupFailure describes a recent unsuccessful local discovery round.
	LastLookupFailure string
}

// DestinationPath reports grant eligibility using the local primary of the
// destination family. Active is the peer preference. Selected is the expected
// path for a unique destination and Candidate marks a possible new-flow path.
type DestinationPath struct {
	PathStatus
	Eligible  bool
	Selected  bool
	Candidate bool
}

// InspectDestination takes a local snapshot without discovering peers or
// opening paths. Existing sessions are included even if their grants differ.
func (n *Node) InspectDestination(ip netip.Addr) DestinationStatus {
	return n.inspectIP(ip, true)
}

func (n *Node) inspectIP(ip netip.Addr, includePaths bool) DestinationStatus {
	var d DestinationStatus
	if !isTunnelUnicast(ip) {
		return d
	}
	n.mu.Lock()
	cfg, now := n.policy.Load(), time.Now()
	d.Route = cfg.importRoute(ip)
	anycast := cfg.cluster.ValidAnycast(ip)
	var ranked map[PeerID]gatewayCandidate
	if cfg.automatic && (anycast || d.Route.Prefix.IsValid() && !d.Route.Via.IsValid()) {
		key := flowKey{innerPacket: innerPacket{destination: ip}}
		candidates, _ := n.gatewayCandidatesLocked(key.innerPacket, now, nil)
		if includePaths && !anycast {
			d.Gateway = chooseGateway(candidates, key, true)
		} else {
			rankGateways(candidates)
		}
		ranked = make(map[PeerID]gatewayCandidate, len(candidates))
		for _, candidate := range candidates {
			ranked[candidate.peer] = candidate
		}
	}

	var current []IPObservation
	d.Observations, current = n.observeIPLocked(ip, now, ranked)
	var sessions []*session
	if includePaths {
		peers := make(map[PeerID]bool)
		switch {
		case cfg.cluster.ValidPrimary(ip):
			d.Owner = n.ownerLocked(ip)
			peers[d.Owner] = true
		case d.Route.Via.IsValid():
			d.Gateway = n.inspectPinnedGatewayLocked(d.Route.Via, ip, now)
			peer := n.ownerLocked(d.Route.Via)
			peers[peer] = peer == d.Gateway
		case anycast || d.Route.Prefix.IsValid():
			for _, claim := range current {
				_, candidate := ranked[claim.Peer]
				peers[claim.Peer] = candidate
			}
		}
		target := cmp.Or(d.Route.Via, ip)
		if miss, ok := n.lookupMisses[target]; ok && now.Sub(miss.at) < queryRetention && len(current) == 0 {
			d.LastLookupFailure = "no verified answer"
			if miss.emptyRounds == 0 {
				d.LastLookupFailure = "query timed out"
			}
		}
		d.Paths, sessions = n.destinationPathsLocked(ip, peers, anycast || len(ranked) > 1)
	}
	port := n.port
	n.mu.Unlock()
	if port != nil && len(d.Paths) > 0 {
		port.mu.Lock()
		for i := range d.Paths {
			d.Paths[i].readQueueLocked(port, sessions[i])
		}
		port.mu.Unlock()
	}
	slices.SortFunc(d.Paths, func(a, b DestinationPath) int { return comparePaths(a.PathStatus, b.PathStatus) })
	slices.SortFunc(d.Observations, func(a, b IPObservation) int {
		return cmp.Or(comparePeer(a.Peer, b.Peer), cmp.Compare(a.Source, b.Source), cmp.Compare(a.Decision, b.Decision),
			a.FirstSeen.Compare(b.FirstSeen), cmp.Compare(a.GrantSHA256, b.GrantSHA256), cmp.Compare(a.NodeSHA256, b.NodeSHA256))
	})
	return d
}

// The current claims are the prefix of rows before historical evidence is added.
// Only those claims identify paths for the current member instance.
func (n *Node) observeIPLocked(ip netip.Addr, now time.Time, ranked map[PeerID]gatewayCandidate) (rows, current []IPObservation) {
	cfg := n.policy.Load()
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
	for peer, intro := range n.introductions.byPeer {
		prefix := prefixFor(intro.Addresses, intro.AnycastIPs, intro.RoutedPrefixes)
		if prefix.IsValid() && now.Before(intro.authorizedUntil) {
			o := intro.observation(peer, "discovered")
			c := ranked[peer]
			o.RouteState, o.RouteCost = c.state, c.cost
			add(o.IPObservation, prefix)
		}
	}
	current = rows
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
	return rows, current
}

func (n *Node) destinationPathsLocked(ip netip.Addr, peers map[PeerID]bool, multiple bool) ([]DestinationPath, []*session) {
	packet := innerPacket{source: n.Addresses().ForIP(ip), destination: ip}
	var paths []DestinationPath
	var sessions []*session
	for peer, target := range peers {
		group := n.peers[peer]
		if group == nil {
			continue
		}
		active := n.preferredSessionLocked(group, false, nil)
		preferred := n.preferredSessionLocked(group, false, &packet)
		for _, s := range group.sessions {
			if s.closed.Load() || !n.sessionAllowedLocked(s) {
				continue
			}
			use := target && s == preferred
			sessions = append(sessions, s)
			paths = append(paths, DestinationPath{
				PathStatus: s.pathStatusLocked(active == s),
				Eligible:   packet.authorizedOn(n, s.localIdentity, s.remoteIdentity),
				Selected:   use && !multiple, Candidate: use && multiple,
			})
		}
	}
	return paths, sessions
}
