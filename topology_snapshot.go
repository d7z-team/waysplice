package waysplice

import (
	"cmp"
	"maps"
	"net/netip"
	"slices"
	"time"

	"gopkg.d7z.net/waysplice/pki"
)

// TopologySnapshot combines observations from one query. Missing contains known
// peers without a report. Automatic discovery cannot enumerate the whole cluster.
type TopologySnapshot struct {
	Observer PeerID
	Reports  []TopologyReport
	Missing  []PeerID
	Partial  bool
}

// TopologyReport describes one member's established sessions at SampledAt.
type TopologyReport struct {
	Peer      PeerID
	Instance  InstanceID
	Addresses pki.Addresses
	SampledAt time.Time
	Paths     []TopologyPath
	Truncated bool `json:",omitempty"`
	Conflict  bool `json:",omitempty"`
}

// TopologyPath is directional. Transport and UnderlayIPv6 describe the
// first leg when Circuit lists an end-to-end relay path.
type TopologyPath struct {
	Peer                      PeerID
	Instance                  InstanceID
	Addresses                 pki.Addresses
	Transport                 string
	UnderlayIPv6              bool
	Circuit                   []PeerID `json:",omitempty"`
	Outgoing, Active, Sending bool
	RTT, Jitter               time.Duration
	Failures                  int
	Degraded, Measured        bool
	// Evidence is "both", "single" or "conflict" for the observed relationship.
	Evidence string
}

// Health reports the local probe and delivery state at sampling time.
func (p TopologyPath) Health() string {
	switch {
	case p.Degraded || p.Failures != 0:
		return "degraded"
	case p.Measured:
		return "healthy"
	default:
		return "unknown"
	}
}

// Role identifies how the reporting peer schedules traffic on this path.
func (p TopologyPath) Role() string {
	switch {
	case p.Active:
		return "primary"
	case p.Sending:
		return "sharing"
	default:
		return "standby"
	}
}

func (snap TopologySnapshot) clone() TopologySnapshot {
	snap.Missing = slices.Clone(snap.Missing)
	snap.Reports = slices.Clone(snap.Reports)
	for i := range snap.Reports {
		r := &snap.Reports[i]
		r.Paths = slices.Clone(r.Paths)
		for j := range r.Paths {
			p := &r.Paths[j]
			p.Circuit = slices.Clone(p.Circuit)
		}
	}
	return snap
}

func (n *Node) topologyReport(cred *credentials) TopologyReport {
	n.mu.Lock()
	now := time.Now()
	r := TopologyReport{
		Peer: n.id, Instance: n.instance, Addresses: cred.identity.Addresses, SampledAt: now.UTC(),
		Paths: make([]TopologyPath, 0, n.sessionCount),
	}
	for _, paths := range n.peers {
		primary := n.preferredSessionLocked(paths, false, nil)
		for _, s := range paths.sessions {
			if s.closed.Load() || !n.sessionAllowedLocked(s) {
				continue
			}
			leg := s
			if s.lease != nil {
				leg = s.lease.legs[0]
			}
			r.Paths = append(r.Paths, TopologyPath{
				Peer: s.peer, Instance: s.instance, Addresses: s.remoteIdentity.Addresses,
				Transport: leg.kind, UnderlayIPv6: leg.remoteEndpoint().Addr().Is6(), Circuit: slices.Clone(s.path),
				Outgoing: s.outgoing, Active: primary == s, Sending: primary == s || paths.isSecondary(s),
				RTT: s.rtt, Jitter: s.jitter, Failures: s.failures, Degraded: s.ipDegraded(), Measured: s.measuredRecently(now),
			})
		}
	}
	n.mu.Unlock()
	// Keep sending paths first when the signed report reaches its frame budget.
	slices.SortStableFunc(r.Paths, func(a, b TopologyPath) int {
		if a.Active != b.Active {
			if a.Active {
				return -1
			}
			return 1
		}
		if a.Sending != b.Sending {
			if a.Sending {
				return -1
			}
			return 1
		}
		return cmp.Or(comparePeer(a.Peer, b.Peer), cmp.Compare(a.Transport, b.Transport))
	})
	return r
}

func (snap *TopologySnapshot) summarize(known map[PeerID]bool) {
	slices.SortFunc(snap.Reports, func(a, b TopologyReport) int {
		return cmp.Or(comparePeer(a.Peer, b.Peer), slices.Compare(a.Instance[:], b.Instance[:]))
	})
	byPeer := make(map[PeerID]*TopologyReport, len(snap.Reports))
	byAddress := make(map[netip.Addr]*TopologyReport, 2*len(snap.Reports))
	// Match the relationship, not individual sessions. A proxy may give the
	// same link different transports at its two ends.
	type link struct {
		a, b PeerID
		via  string
	}
	links := make(map[link][]*TopologyPath)
	for i := range snap.Reports {
		r := &snap.Reports[i]
		if prev := byPeer[r.Peer]; prev != nil {
			r.Conflict, prev.Conflict = true, true
		}
		byPeer[r.Peer] = r
		for _, ip := range [...]netip.Addr{r.Addresses.IPv4, r.Addresses.IPv6} {
			if prev := byAddress[ip]; prev != nil && prev.Peer != r.Peer {
				r.Conflict, prev.Conflict = true, true
			}
			byAddress[ip] = r
		}
		for j := range r.Paths {
			p := &r.Paths[j]
			known[p.Peer] = true
			for _, hop := range p.Circuit {
				known[hop] = true
			}
			a, b, path := r.Peer, p.Peer, p.Circuit
			if comparePeer(a, b) > 0 {
				a, b = b, a
				path = slices.Clone(path)
				slices.Reverse(path)
			}
			k := link{a, b, string(appendPath(nil, path))}
			links[k] = append(links[k], p)
		}
	}
	for id, r := range byPeer {
		delete(known, id)
		snap.Partial = snap.Partial || r.Truncated || r.Conflict
	}
	for k, paths := range links {
		a, b := byPeer[k.a], byPeer[k.b]
		evidence := "single"
		if a != nil && b != nil {
			var fromA, fromB bool
			conflict := a.Conflict || b.Conflict
			for _, p := range paths {
				fromA = fromA || p.Peer == k.b
				fromB = fromB || p.Peer == k.a
				other := byPeer[p.Peer]
				if p.Instance != other.Instance || p.Addresses != other.Addresses {
					conflict = true
				}
			}
			switch {
			case conflict || !fromA && !a.Truncated || !fromB && !b.Truncated:
				evidence = "conflict"
				snap.Partial = true
			case fromA && fromB:
				evidence = "both"
			}
		}
		for _, p := range paths {
			p.Evidence = evidence
		}
	}
	snap.Missing = slices.SortedFunc(maps.Keys(known), comparePeer)
	if len(snap.Missing) > maxTopologyLegs {
		snap.Missing = snap.Missing[:maxTopologyLegs]
	}
	snap.Partial = snap.Partial || len(snap.Missing) != 0
}
