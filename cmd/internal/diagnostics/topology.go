package diagnostics

import (
	"fmt"
	"strings"

	"gopkg.d7z.net/waysplice"
)

func formatTopology(s waysplice.TopologySnapshot, dot bool) string {
	var b strings.Builder
	summary := fmt.Sprintf("%d reports, %d missing", len(s.Reports), len(s.Missing))
	if s.Partial {
		summary += " (partial)"
	}
	if dot {
		fmt.Fprintf(&b, "digraph topology {\n  graph [label=%q];\n", summary)
	} else {
		fmt.Fprintf(&b, "Observer %s  %s\n", s.Observer, summary)
	}
	names := make(map[waysplice.PeerID]string)
	instances := make(map[waysplice.PeerID]int)
	for _, r := range s.Reports {
		instances[r.Peer]++
		names[r.Peer] = r.Addresses.IPv4.String()
		for _, p := range r.Paths {
			if names[p.Peer] == "" && p.Addresses.IPv4.IsValid() {
				names[p.Peer] = p.Addresses.IPv4.String()
			}
		}
	}
	name := func(id waysplice.PeerID) string {
		if n := names[id]; n != "" {
			return n
		}
		return id.String()[:12]
	}
	nodeID := func(id waysplice.PeerID, instance waysplice.InstanceID) string {
		if instances[id] > 1 {
			return id.String() + "/" + instance.String()
		}
		return id.String()
	}
	for _, id := range s.Missing {
		if dot {
			fmt.Fprintf(&b, "  \"%s\" [label=%q,style=dashed];\n", id, name(id)+" (unknown)")
		} else if addr := names[id]; addr != "" {
			fmt.Fprintf(&b, "No report: %s  %s\n", addr, id)
		} else {
			fmt.Fprintf(&b, "No report: %s\n", id)
		}
	}
	for _, r := range s.Reports {
		label := r.Addresses.IPv4.String()
		if r.Conflict {
			label += " (conflict)"
		}
		if r.Truncated {
			label += " (truncated)"
		}
		if dot {
			if instances[r.Peer] > 1 {
				label += " " + r.Instance.String()[:8]
			}
			fmt.Fprintf(&b, "  %q [label=%q];\n", nodeID(r.Peer, r.Instance), label)
		} else {
			fmt.Fprintf(&b, "\n%s  %s  %s  instance=%s  %s\n", label, r.Addresses.IPv6, r.Peer, r.Instance, timestamp(r.SampledAt))
			if len(r.Paths) == 0 && !r.Truncated {
				b.WriteString("  No established paths.\n")
			}
		}
		for _, p := range r.Paths {
			link := p.Transport + " IPv4"
			if p.UnderlayIPv6 {
				link = p.Transport + " IPv6"
			}
			if len(p.Circuit) > 2 {
				var via []string
				for _, hop := range p.Circuit[1 : len(p.Circuit)-1] {
					via = append(via, name(hop))
				}
				link = "relay via " + strings.Join(via, " -> ") + " (first hop " + link + ")"
			}
			direction := "inbound"
			if p.Outgoing {
				direction = "outbound"
			}
			info := fmt.Sprintf("%s  %s  %s  %s  rtt=%s  jitter=%s  failures=%d  evidence=%s", p.Role(), link, direction, p.Health(), latency(p.RTT), latency(p.Jitter), p.Failures, p.Evidence)
			if dot {
				fmt.Fprintf(&b, "  %q -> %q [label=%q];\n", nodeID(r.Peer, r.Instance), nodeID(p.Peer, p.Instance), info)
			} else {
				fmt.Fprintf(&b, "  -> %s  %s\n", p.Addresses.IPv4, info)
			}
		}
	}
	if dot {
		b.WriteString("}\n")
	}
	return b.String()
}
