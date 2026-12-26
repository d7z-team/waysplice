// Package status queries a running mesh node.
package status

import (
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"time"

	"gopkg.d7z.net/waysplice/cmd/internal/command"
	"gopkg.d7z.net/waysplice/service/localapi"

	"github.com/spf13/cobra"
)

func formatStatus(s localapi.Snapshot) string {
	var b strings.Builder
	authorizedUntil := "none"
	if !s.Node.AuthorizedUntil.IsZero() {
		authorizedUntil = s.Node.AuthorizedUntil.UTC().Format(time.RFC3339)
	}
	fmt.Fprintf(&b, "Peer: %s\nIPv4: %s  IPv6: %s\n", s.Node.Peer, s.Addresses.IPv4, s.Addresses.IPv6)
	fmt.Fprintf(&b, "Credentials ready: %t  Authorized until: %s\n", s.Node.Ready, authorizedUntil)
	fmt.Fprintf(&b, "Direct neighbors: %d  Direct paths: %d  Relay paths: %d\n", s.DirectNeighbors, s.DirectPaths, s.RelayPaths)
	fmt.Fprintf(&b, "Transit enabled: %t  Transit circuits: %d  Draining: %t\n", s.Relay.Enabled, s.Relay.TransitCircuits, s.Relay.Draining)
	fmt.Fprintf(&b, "Node serial: %s  Grant serial: %s\n", s.Node.NodeSerial, s.Node.GrantSerial)
	fmt.Fprintf(&b, "Manual revocations: %d peers, %d certificates\n", s.DeniedPeers, s.DeniedCertificates)
	fmt.Fprintf(&b, "Node expires: %s  Grant expires: %s\n", s.Node.NodeExpires.UTC().Format(time.RFC3339), s.Node.GrantExpires.UTC().Format(time.RFC3339))
	if len(s.Node.Groups) > 0 {
		fmt.Fprintf(&b, "Groups: %s\n", strings.Join(s.Node.Groups, ","))
	}
	if t := s.Traffic; t.PeerQueueDrops != 0 || t.DiscoveryQueueDrops != 0 {
		fmt.Fprintf(&b, "Queue drops: %d peer, %d discovery\n", t.PeerQueueDrops, t.DiscoveryQueueDrops)
	}
	f := s.Node.Firewall
	outbound := fmt.Sprint(f.OutboundRules)
	if f.DefaultOutbound {
		outbound = "allow (default)"
	}
	fmt.Fprintf(&b, "Firewall: inbound=%d outbound=%s forward=%d active_flows=%d\n", f.InboundRules, outbound, f.ForwardRules, f.ActiveFlows)
	fmt.Fprintf(&b, "Dropped: %d inbound, %d outbound, %d forward\n", f.DroppedInbound, f.DroppedOutbound, f.DroppedForward)
	for _, f := range s.Forwards {
		fmt.Fprintf(&b, "Forward %s %s: %s -> %s\n", f.Direction, f.Protocol, f.Listen, f.Target)
	}
	for _, evidence := range s.Evidence {
		fmt.Fprintf(&b, "%s %s (%s): state=%s pending=%t", evidence.Protocol, evidence.URL, evidence.Issuer, evidence.State, evidence.Pending)
		if evidence.Serial != "" {
			fmt.Fprintf(&b, " serial=%s", evidence.Serial)
		}
		if evidence.Number != "" {
			fmt.Fprintf(&b, " number=%s entries=%d", evidence.Number, evidence.Entries)
		}
		if !evidence.NextUpdate.IsZero() {
			fmt.Fprintf(&b, " next_update=%s", evidence.NextUpdate.UTC().Format(time.RFC3339))
		}
		if evidence.LastError != "" {
			fmt.Fprintf(&b, " last_error=%q", evidence.LastError)
		}
		b.WriteByte('\n')
	}
	for family, reason := range s.Node.ListenerErrors {
		fmt.Fprintf(&b, "Listener %s: %s\n", family, reason)
	}
	if s.Destination != nil {
		writeDestination(&b, s)
	}
	return b.String()
}

func writeDestination(b *strings.Builder, s localapi.Snapshot) {
	d := s.Destination
	fmt.Fprintf(b, "Destination: %s (%s)\n", d.IP, d.Kind)
	if d.Route != nil {
		gateway := "auto"
		if d.Route.Via.IsValid() {
			gateway = d.Route.Via.String()
		}
		fmt.Fprintf(b, "Route: %s via %s\n", d.Route.Prefix, gateway)
	}
	if d.Gateway != nil {
		fmt.Fprintf(b, "Discovered gateway: %s\n", d.Gateway)
	}
	if d.Owner != nil {
		fmt.Fprintf(b, "Owner: %s\n", d.Owner)
	}
	if p := d.PathPolicy; p != nil {
		fmt.Fprintf(b, "Path policy: %s", p.Configured)
		if p.Effective != "" && p.Effective != p.Configured {
			fmt.Fprintf(b, " (effective: %s)", p.Effective)
		}
		b.WriteByte('\n')
	}
	switch {
	case d.Path != nil:
		if len(d.Path.Groups) > 0 {
			fmt.Fprintf(b, "Peer groups: %s\n", strings.Join(d.Path.Groups, ","))
		}
		fmt.Fprintf(b, "Preferred path: %s", d.Path.Transport)
		if d.Path.Transport == "relay" {
			fmt.Fprintf(b, " %v", d.Path.Circuit)
		} else {
			fmt.Fprintf(b, " %s", d.Path.Endpoint)
		}
		b.WriteByte('\n')
	case d.Owner != nil && *d.Owner == s.Node.Peer:
		b.WriteString("Delivery: local\n")
	case d.Owner != nil || d.Gateway != nil:
		b.WriteString("Preferred path: no established path\n")
	case d.Kind == "primary":
		b.WriteString("Preferred path: peer not discovered\n")
	case d.Kind == "downstream":
		b.WriteString("Discovered gateway: none\n")
	}
	for _, o := range d.Observations {
		fmt.Fprintf(b, "Observation: %s %s %s %s\n", o.Source, o.Decision, o.Peer, o.Prefix)
	}
}

func NewCommand() *cobra.Command {
	var socket, ip string
	var asJSON bool
	cmd := command.New("status", "Query a running node over its local management socket (Linux and macOS)")
	cmd.Example = "  waysplice status --ip fd13::2 --json"
	cmd.Flags().StringVar(&socket, "socket", "", "absolute path to the local management socket")
	cmd.Flags().StringVar(&ip, "ip", "", "inspect a destination IP")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print JSON")
	command.Files(cmd, "socket")
	cmd.RunE = func(cmd *cobra.Command, _ []string) error {
		var addr netip.Addr
		if ip != "" {
			var err error
			addr, err = netip.ParseAddr(ip)
			if err != nil {
				return err
			}
		}
		client := localapi.Client{SocketPath: socket}
		snapshot, err := client.Status(cmd.Context(), addr)
		if err != nil {
			return err
		}
		if asJSON {
			return json.NewEncoder(cmd.OutOrStdout()).Encode(snapshot)
		}
		_, err = io.WriteString(cmd.OutOrStdout(), formatStatus(snapshot))
		return err
	}
	return cmd
}
