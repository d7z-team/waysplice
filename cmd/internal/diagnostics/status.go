package diagnostics

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/service/localapi"
)

func byteSize(n uint64) string {
	if n < 1024 {
		return fmt.Sprintf("%d B", n)
	}
	size := float64(n)
	unit := 0
	for size >= 1024 {
		size /= 1024
		unit++
	}
	return fmt.Sprintf("%.1f %ciB", size, " KMGTPE"[unit])
}

func formatStatus(s localapi.Snapshot, verbose bool) string {
	var b strings.Builder
	n, t, relay := s.Node, s.Traffic, s.Relay
	peerID := func(id waysplice.PeerID) string {
		if verbose {
			return id.String()
		}
		return id.String()[:12]
	}
	fmt.Fprintf(&b, "Peer: %s  IPv4: %s  IPv6: %s\n", peerID(n.Peer), s.Addresses.IPv4, s.Addresses.IPv6)
	if n.UpstreamPeer != (waysplice.PeerID{}) {
		fmt.Fprintf(&b, "Upstream: %s\n", peerID(n.UpstreamPeer))
	}
	if len(n.Groups) > 0 {
		fmt.Fprintf(&b, "Groups: %s\n", strings.Join(n.Groups, ","))
	}
	if n.TopologyRead {
		b.WriteString("Topology read: allowed\n")
	}
	fmt.Fprintf(&b, "Credentials ready: %t  Authorized until: %s\n", n.Ready, timestamp(n.AuthorizedUntil))
	for _, listener := range s.Listeners {
		fmt.Fprintf(&b, "Listen: %s://%s\n", listener.Network, listener.Address)
	}
	if verbose {
		if len(s.Advertised) == 0 {
			b.WriteString("Advertised: none\n")
		}
		for _, ep := range s.Advertised {
			fmt.Fprintf(&b, "Advertised: %s://%s\n", ep.Network, ep.Address)
		}
	}
	fmt.Fprintf(&b, "Direct neighbors: %d  Direct paths: %d  Relay paths: %d\n", s.DirectNeighbors, s.DirectPaths, s.RelayPaths)
	fmt.Fprintf(&b, "Transit enabled: %t  Transit circuits: %d  Draining: %t\n", relay.Enabled, relay.TransitCircuits, relay.Draining)
	fmt.Fprintf(&b, "Traffic: sent=%s received=%s queued=%d\n", byteSize(t.SentBytes), byteSize(t.ReceivedBytes), t.Queued)
	f := n.Firewall
	outbound := fmt.Sprint(f.OutboundRules)
	if f.DefaultOutbound {
		outbound = "allow (default)"
	}
	fmt.Fprintf(&b, "Firewall: inbound=%d outbound=%s forward=%d active_flows=%d\n", f.InboundRules, outbound, f.ForwardRules, f.ActiveFlows)
	fmt.Fprintf(&b, "Dropped: %d inbound, %d outbound, %d forward\n", f.DroppedInbound, f.DroppedOutbound, f.DroppedForward)
	if verbose || t.PeerQueueDrops != 0 || t.DiscoveryQueueDrops != 0 {
		fmt.Fprintf(&b, "Queue drops: %d peer, %d discovery\n", t.PeerQueueDrops, t.DiscoveryQueueDrops)
	}
	for _, family := range slices.Sorted(maps.Keys(n.ListenerErrors)) {
		fmt.Fprintf(&b, "Listener %s: %s\n", family, n.ListenerErrors[family])
	}
	if n.LastError != "" {
		fmt.Fprintf(&b, "Last connection error: %s\n", n.LastError)
	}
	if t.LastDrop != "" {
		fmt.Fprintf(&b, "Last packet drop: %s\n", t.LastDrop)
	}
	if !verbose {
		return b.String()
	}

	fmt.Fprintf(&b, "\nInstance: %s\nNode serial: %s  Expires: %s\nGrant serial: %s  Expires: %s\n", n.Instance, n.NodeSerial, timestamp(n.NodeExpires), n.GrantSerial, timestamp(n.GrantExpires))
	fmt.Fprintf(&b, "Manual revocations: %d peers, %d certificates\n", s.DeniedPeers, s.DeniedCertificates)
	for _, e := range s.Evidence {
		fmt.Fprintf(&b, "%s %s (%s): state=%s pending=%t", e.Protocol, e.URL, e.Issuer, e.State, e.Pending)
		if e.Serial != "" {
			fmt.Fprintf(&b, " serial=%s", e.Serial)
		}
		if e.Number != "" {
			fmt.Fprintf(&b, " number=%s entries=%d", e.Number, e.Entries)
		}
		if !e.NextUpdate.IsZero() {
			fmt.Fprintf(&b, " next_update=%s", timestamp(e.NextUpdate))
		}
		if e.LastError != "" {
			fmt.Fprintf(&b, " last_error=%q", e.LastError)
		}
		b.WriteByte('\n')
	}
	for _, f := range s.Forwards {
		fmt.Fprintf(&b, "Forward %s %s: %s -> %s", f.Direction, f.Protocol, f.Listen, f.Target)
		if f.ProxyProtocol != "" {
			fmt.Fprintf(&b, "  proxy_protocol=%s", f.ProxyProtocol)
		}
		b.WriteByte('\n')
	}
	fmt.Fprintf(&b, "\nPackets: sent=%d received=%d rejected_in=%d rejected_out=%d\n", t.SentPackets, t.ReceivedPackets, t.RejectedInbound, t.RejectedOutbound)
	fmt.Fprintf(&b, "Transport: scheduled=%s dial_failures=%d rejected_handshakes=%d\n", byteSize(n.BytesScheduled), n.DialFailures, n.RejectedInboundHandshakes)
	fmt.Fprintf(&b, "Discovery: lookup_timeouts=%d lookup_limit_drops=%d time_window_drops=%d\n", n.LookupTimeouts, n.LookupLimitDrops, n.DiscoveryTimeDrops)
	fmt.Fprintf(&b, "Circuits: reserved=%d rejected_capacity=%d rejected_peer_limit=%d rejected_draining=%d\n", n.Circuits, relay.RejectedCapacity, relay.RejectedPeerLimit, relay.RejectedDraining)
	return b.String()
}
