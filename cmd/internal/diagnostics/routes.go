package diagnostics

import (
	"fmt"
	"net/netip"
	"strings"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/service/localapi"
)

func routeDescription(route waysplice.ImportedRoute) string {
	via := "auto"
	if route.Via.IsValid() {
		via = route.Via.String()
	}
	return fmt.Sprintf("%s via %s", route.Prefix, via)
}

func formatRoutes(r localapi.Routes) string {
	var b strings.Builder
	for _, p := range r.Members {
		fmt.Fprintf(&b, "Members: %s\n", p)
	}
	for _, ip := range r.Anycast {
		fmt.Fprintf(&b, "Anycast: %s\n", ip)
	}
	for _, p := range r.Advertise {
		fmt.Fprintf(&b, "Advertise: %s\n", p)
	}
	for _, route := range r.Accept {
		fmt.Fprintf(&b, "Accept: %s\n", routeDescription(route))
	}
	for _, exit := range r.Exits {
		fmt.Fprintf(&b, "Exit: %s  advertised=%d established=%d\n", exit.Prefix, exit.Advertised, exit.Established)
	}
	return b.String()
}

func formatLookup(d *localapi.Destination, verbose bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Destination: %s (%s)\n", d.IP, d.Kind)
	if d.Route != nil {
		fmt.Fprintf(&b, "Route: %s\n", routeDescription(*d.Route))
	}
	if d.Gateway != nil {
		fmt.Fprintf(&b, "Candidate gateway: %s", d.Gateway)
		if ip := d.GatewayAddress(); ip.IsValid() {
			fmt.Fprintf(&b, " (%s)", ip)
		}
		b.WriteByte('\n')
	}
	if d.Owner != nil {
		fmt.Fprintf(&b, "Owner: %s\n", d.Owner)
	}
	if p := d.PathPolicy; p != nil {
		fmt.Fprintf(&b, "Path policy: %s", p.Configured)
		if p.Effective != "" && p.Effective != p.Configured {
			fmt.Fprintf(&b, " (effective: %s)", p.Effective)
		}
		b.WriteByte('\n')
	}
	switch {
	case d.Local:
		b.WriteString("Delivery: local\n")
	case d.PathPolicy != nil && d.PathPolicy.Effective == "blocked":
		b.WriteString("Delivery: blocked by path policy\n")
	case d.Path != nil:
		p := d.Path
		if len(p.Groups) > 0 {
			fmt.Fprintf(&b, "Peer groups: %s\n", strings.Join(p.Groups, ","))
		}
		fmt.Fprintf(&b, "Preferred path: %s %s  RTT: %s\n", p.Transport, pathTarget(p, d.IP, nil), latency(p.RTT))
	case d.Owner != nil || d.Gateway != nil:
		b.WriteString("Preferred path: no established path\n")
	case d.Kind == "primary":
		b.WriteString("Preferred path: peer not discovered\n")
	case d.Kind == "downstream" && d.Route == nil:
		b.WriteString("Route: not imported\n")
	case d.Kind == "downstream":
		b.WriteString("Candidate gateway: waiting for advertisement\n")
	case d.Kind == "anycast":
		fmt.Fprintf(&b, "Anycast candidates: %d\n", len(d.Candidates))
		addresses := make(map[waysplice.PeerID]netip.Addr, len(d.Candidates))
		for _, o := range d.Observations {
			if o.Decision == "configured" || o.Decision == "discovered" {
				addresses[o.Peer] = memberAddress(o.Addresses, d.IP)
			}
		}
		for _, peer := range d.Candidates {
			fmt.Fprintf(&b, "  %s", peer)
			if addr := addresses[peer]; addr.IsValid() {
				fmt.Fprintf(&b, "  %s", addr)
			}
			b.WriteByte('\n')
		}
	case d.Kind == "broadcast" || d.Kind == "multicast":
		b.WriteString("Delivery: group, no single path\n")
	}
	if verbose {
		writeObservations(&b, d.Observations)
	}
	return b.String()
}

func writeObservations(b *strings.Builder, observations []waysplice.IPObservation) {
	for _, o := range observations {
		fmt.Fprintf(b, "\nObservation: %s %s  %s %s\n", o.Source, o.Decision, o.Match, o.Prefix)
		fmt.Fprintf(b, "Peer: %s  %s  %s\n", o.Peer, o.Addresses.IPv4, o.Addresses.IPv6)
		if o.Instance != (waysplice.InstanceID{}) {
			fmt.Fprintf(b, "Instance: %s\n", o.Instance)
		}
		if !o.LastSeen.IsZero() {
			fmt.Fprintf(b, "First seen: %s  Last seen: %s\n", timestamp(o.FirstSeen), timestamp(o.LastSeen))
		}
		if o.Endpoint.IsValid() {
			fmt.Fprintf(b, "Observed: %s://%s\n", o.Transport, o.Endpoint)
		}
		for _, ep := range o.Advertised {
			fmt.Fprintf(b, "Advertised: %s://%s\n", ep.Network, ep.Address)
		}
		if len(o.Circuit) > 0 {
			fmt.Fprintf(b, "Circuit IDs: %v\n", o.Circuit)
		}
		if o.NodeSHA256 != "" {
			fmt.Fprintf(b, "Node SHA256: %s\nGrant SHA256: %s\n", o.NodeSHA256, o.GrantSHA256)
		}
	}
}
