package diagnostics

import (
	"crypto/tls"
	"fmt"
	"net/netip"
	"strings"
	"text/tabwriter"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/service/localapi"
)

func selectPaths(paths []waysplice.PathStatus, member netip.Addr, all bool) []*waysplice.PathStatus {
	selected := make([]*waysplice.PathStatus, 0)
	for i := range paths {
		p := &paths[i]
		if member.IsValid() {
			if member != p.Addresses.IPv4 && member != p.Addresses.IPv6 {
				continue
			}
		} else if !all && !p.Sending && p.ReceiveBytesPerSecond == 0 {
			continue
		}
		selected = append(selected, p)
	}
	return selected
}

func pathTransport(p *waysplice.PathStatus) string {
	transport := p.Transport
	if hop := p.FirstHop; hop != nil {
		transport = "relay via " + hop.Transport
	}
	transport = strings.TrimSpace(transport + " " + p.UnderlayFamily())
	if p.Outgoing {
		transport += " outbound"
	} else {
		transport += " inbound"
	}
	if p.Preference != "" {
		transport += " (" + p.Preference + " preference)"
	}
	return transport
}

func pathState(p *waysplice.PathStatus) string {
	state := "standby"
	if p.Active {
		state = "preferred"
	} else if p.Sending {
		state = "sending"
	}
	if p.Degraded {
		state += " (degraded)"
	}
	return state
}

func pathRates(p *waysplice.PathStatus) string {
	return fmt.Sprintf("sent=%s/s received=%s/s", byteSize(p.SendBytesPerSecond), byteSize(p.ReceiveBytesPerSecond))
}

func pathTarget(p *waysplice.PathStatus, ip netip.Addr, names map[waysplice.PeerID]netip.Addr) string {
	if p.Transport != "relay" {
		return p.Endpoint.String()
	}
	hops := make([]string, len(p.Circuit))
	for i, peer := range p.Circuit {
		switch {
		case i == 0:
			hops[i] = "local"
		case i == len(p.Circuit)-1:
			hops[i] = p.Addresses.ForIP(ip).String()
		case i == 1 && p.FirstHop != nil:
			hops[i] = p.FirstHop.Addresses.ForIP(ip).String()
		case names[peer].IsValid():
			hops[i] = names[peer].String()
		default:
			hops[i] = peer.String()[:12]
		}
	}
	return strings.Join(hops, " -> ")
}

func formatPaths(paths []waysplice.PathStatus, selected []*waysplice.PathStatus, ip netip.Addr, verbose bool) string {
	if len(selected) == 0 {
		if ip.IsValid() {
			return fmt.Sprintf("No established path to %s. Try waysplice lookup %s.\n", ip, ip)
		}
		return "No established paths.\n"
	}
	names := make(map[waysplice.PeerID]netip.Addr, len(paths))
	for i := range paths {
		p := &paths[i]
		names[p.Peer] = p.Addresses.ForIP(ip)
	}
	var b strings.Builder
	streamStatus := func(p *waysplice.PathStatus) string {
		return fmt.Sprintf("stream_failures=%d recovered_at=%s", p.StreamCheckFailures, timestamp(p.StreamRecoveredAt))
	}
	if !ip.IsValid() {
		table := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
		_, _ = fmt.Fprintln(table, "MEMBER\tSTATE\tTRANSPORT\tRTT\tCOST\tJITTER\tFAILURES\tQUEUE\tSENT/s\tRECEIVED/s\tDELIVERED/s\tENDPOINT / CIRCUIT")
		for _, p := range selected {
			target := pathTarget(p, ip, names)
			if verbose && p.Transport == "udp" {
				target += "  " + streamStatus(p)
			}
			_, _ = fmt.Fprintf(table, "%s\t%s\t%s\t%s\t%s\t%s\t%d\t%d\t%s\t%s\t%s\t%s\n",
				p.Addresses.IPv4, pathState(p), pathTransport(p), latency(p.RTT), latency(p.QualityCost), latency(p.Jitter), p.Failures, p.PathQueued,
				byteSize(p.SendBytesPerSecond), byteSize(p.ReceiveBytesPerSecond), byteSize(p.DeliveryBytesPerSecond), target)
		}
		_ = table.Flush()
		return b.String()
	}

	first := selected[0]
	fmt.Fprintf(&b, "Peer: %s\nIPv4: %s  IPv6: %s\n", first.Peer, first.Addresses.IPv4, first.Addresses.IPv6)
	if first.Active {
		fmt.Fprintf(&b, "Queued packets: %d\n", first.PeerQueued)
		writePathDecision(&b, first, "")
	} else {
		b.WriteString("No preferred path.\n")
	}
	for _, p := range selected {
		fmt.Fprintf(&b, "\n%s  %s  %s\n", pathState(p), pathTransport(p), pathTarget(p, ip, names))
		if hop := p.FirstHop; hop != nil {
			fmt.Fprintf(&b, "First relay: %s  %s://%s\n", hop.Addresses.ForIP(ip), hop.Transport, hop.Endpoint)
			fmt.Fprintf(&b, "Circuit IDs: %v\n", p.Circuit)
		}
		fmt.Fprintf(&b, "RTT: %s  Jitter: %s  Cost: %s  Failures: %d  IP limit: %d B\n", latency(p.RTT), latency(p.Jitter), latency(p.QualityCost), p.Failures, p.RemoteIPLimit)
		fmt.Fprintf(&b, "IP: queue=%d %s delivered=%s/s\n", p.PathQueued, pathRates(p), byteSize(p.DeliveryBytesPerSecond))
		fmt.Fprintf(&b, "Striped packets: %d  Remote drops: %d  Reorder timeouts: %d\n", p.StripedPackets, p.RemoteDrops, p.ReorderTimeouts)
		fmt.Fprintf(&b, "Last successful probe: %s\n", timestamp(p.LastProbeSuccess))
		fmt.Fprintf(&b, "Instance: %s\n", p.Instance)
		if len(p.Groups) > 0 {
			fmt.Fprintf(&b, "Groups: %s\n", strings.Join(p.Groups, ","))
		}
		fmt.Fprintf(&b, "%s  Group: %s  ALPN: %s\n", tls.VersionName(p.TLSVersion), p.TLSGroup, p.ALPN)
		fmt.Fprintf(&b, "Node serial: %s  Grant serial: %s\n", p.NodeSerial, p.GrantSerial)
		fmt.Fprintf(&b, "Authorized until: %s  Grant expires: %s\n", timestamp(p.AuthorizedUntil), timestamp(p.GrantExpires))
		if p.Transport == "udp" {
			fmt.Fprintf(&b, "QUIC: sent=%s received=%s lost=%d/%d cwnd=%d B datagram=%d B stream_fallbacks=%d\n",
				byteSize(p.QUICBytesSent), byteSize(p.QUICBytesReceived), p.QUICPacketsLost, p.QUICPacketsSent, p.CongestionWindow, p.DatagramSize, p.StreamFallbacks)
			if verbose {
				fmt.Fprintf(&b, "QUIC checks: %s\n", streamStatus(p))
			}
		}
	}
	return b.String()
}

func writePathDecision(b *strings.Builder, p *waysplice.PathStatus, indent string) {
	if !p.LastSwitch.IsZero() {
		fmt.Fprintf(b, "%sLast path switch: %s (%s)\n", indent, timestamp(p.LastSwitch), p.SwitchReason)
	}
	if !p.QualityHoldUntil.IsZero() {
		fmt.Fprintf(b, "%sQuality hold until: %s\n", indent, timestamp(p.QualityHoldUntil))
	}
	if p.SplitState != "" {
		fmt.Fprintf(b, "%sSplit: %s\n", indent, p.SplitState)
	}
	if p.LastSplitReason != "" {
		fmt.Fprintf(b, "%sLast split exit: %s\n", indent, p.LastSplitReason)
	}
}

func formatTrace(event localapi.TraceEvent, ip netip.Addr) string {
	if p := event.Path; p != nil {
		var b strings.Builder
		fmt.Fprintf(&b, "Member: %s  Path: %s  End-to-end RTT: %s\n", ip, p.Transport, latency(p.RTT))
		if hop := p.FirstHop; hop != nil {
			fmt.Fprintf(&b, "Circuit: %s\nFirst relay: %s  Physical target: %s://%s\n", pathTarget(p, ip, nil), hop.Addresses.ForIP(ip), hop.Transport, hop.Endpoint)
		} else {
			fmt.Fprintf(&b, "Physical target: %s://%s\n", p.Transport, p.Endpoint)
		}
		return b.String()
	}
	h := event.Hop
	if h.Status == "timeout" {
		return fmt.Sprintf("%2d  *\n", h.TTL)
	}
	var suffix string
	switch h.Status {
	case "reached":
		suffix = "  reached"
	case "unreachable":
		suffix = fmt.Sprintf("  unreachable (code %d)", h.Code)
	}
	return fmt.Sprintf("%2d  %s  %s%s\n", h.TTL, h.Address, latency(h.RTT), suffix)
}
