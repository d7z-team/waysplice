package diagnostics

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/pki"
	"gopkg.d7z.net/waysplice/service/localapi"

	"github.com/stretchr/testify/require"
)

func TestLookupCandidates(t *testing.T) {
	peer := waysplice.PeerID{1}
	addr := pki.Addresses{IPv4: netip.MustParseAddr("10.13.0.2"), IPv6: netip.MustParseAddr("fd13::2")}
	d := &localapi.Destination{
		Kind: "anycast", IP: netip.MustParseAddr("fd13::c8"), Candidates: []waysplice.PeerID{peer},
		Observations: []waysplice.IPObservation{
			{Peer: peer, Addresses: addr, Decision: "configured"},
			{Peer: peer, Addresses: addr, Decision: "discovered", RouteState: "preferred", RouteCost: 7 * time.Millisecond},
		},
	}
	result := formatLookup(d, false)
	require.Equal(t, 1, strings.Count(result, peer.String()))
	require.Contains(t, result, "fd13::2  preferred  cost=7.000ms")

	d = &localapi.Destination{
		Kind: "downstream", IP: netip.MustParseAddr("2001:db8::1"), Gateway: &peer,
		Route:        &waysplice.ImportedRoute{Prefix: netip.MustParsePrefix("::/0")},
		Observations: d.Observations[1:],
	}
	require.Contains(t, formatLookup(d, false), "Candidate gateway: "+peer.String()+" (fd13::2)")
	d.Path = &waysplice.PathStatus{Addresses: addr, Transport: "tcp"}
	require.Equal(t, addr.IPv6, d.GatewayAddress())
}

func TestPathSelection(t *testing.T) {
	relay := waysplice.PathStatus{
		Peer: waysplice.PeerID{1}, Addresses: pki.Addresses{IPv4: netip.MustParseAddr("10.13.0.1"), IPv6: netip.MustParseAddr("fd13::1")},
		Transport: "udp", Active: true, Sending: true, StreamRecoveredAt: time.Unix(42, 0),
	}
	target := waysplice.PathStatus{
		Peer: waysplice.PeerID{2}, Addresses: pki.Addresses{IPv4: netip.MustParseAddr("10.13.0.2"), IPv6: netip.MustParseAddr("fd13::2")},
		Transport: "relay", Active: true, Sending: true, Circuit: []waysplice.PeerID{{3}, {4}, relay.Peer, {2}},
		QualityCost: 45 * time.Millisecond, QualityHoldUntil: time.Unix(31, 0), SplitState: "trial", LastSplitReason: "low demand",
		LastSwitch: time.Unix(1, 0), SwitchReason: "failover", LastProbeSuccess: time.Unix(2, 0), PeerQueued: 3,
		FirstHop: &waysplice.RelayHop{
			Addresses: pki.Addresses{IPv4: netip.MustParseAddr("10.13.0.4"), IPv6: netip.MustParseAddr("fd13::4")},
			Transport: "tcp", Endpoint: netip.MustParseAddrPort("192.0.2.4:4242"),
		},
	}
	paths := []waysplice.PathStatus{
		target,
		{Peer: target.Peer, Addresses: target.Addresses, Transport: "tcp", Degraded: true},
		relay,
	}
	standby := &paths[1]
	require.Equal(t, []*waysplice.PathStatus{&target, &relay}, selectPaths(paths, netip.Addr{}, false))
	all := selectPaths(paths, netip.Addr{}, true)
	require.Equal(t, []*waysplice.PathStatus{&target, standby, &relay}, all)
	require.Contains(t, formatPaths(paths, all, netip.Addr{}, false), "standby (degraded)")
	const checks = "stream_failures=0 recovered_at=1970-01-01T00:00:42Z"
	for _, ip := range []netip.Addr{{}, relay.Addresses.IPv4} {
		selected := selectPaths(paths, ip, true)
		require.NotContains(t, formatPaths(paths, selected, ip, false), "stream_failures=")
		require.Contains(t, formatPaths(paths, selected, ip, true), checks)
	}
	standby.Degraded = false
	standby.Sending = true
	require.Equal(t, all, selectPaths(paths, netip.Addr{}, false))
	standby.Sending, standby.ReceiveBytesPerSecond = false, 1024
	require.Equal(t, all, selectPaths(paths, netip.Addr{}, false))
	standby.Sending, standby.Preference = true, "peer"
	standby.PathQueued, standby.DeliveryBytesPerSecond = 2, 2048
	member := selectPaths(paths, target.Addresses.IPv6, false)
	require.Equal(t, []*waysplice.PathStatus{&target, standby}, member)
	details := formatPaths(paths, member, target.Addresses.IPv6, false)
	require.Contains(t, details, "local -> fd13::4 -> fd13::1 -> fd13::2")
	require.Contains(t, details, "tcp://192.0.2.4:4242")
	require.Contains(t, details, "Queued packets: 3")
	require.Contains(t, details, "Cost: 45.000ms")
	require.Contains(t, details, "Split: trial")
	require.Contains(t, details, "Last split exit: low demand")
	require.Contains(t, details, "Quality hold until: 1970-01-01T00:00:31Z")
	require.Contains(t, details, "sending  tcp")
	require.Contains(t, details, "inbound (peer preference)")
	require.Contains(t, details, "queue=2 sent=0 B/s received=1.0 KiB/s delivered=2.0 KiB/s")
	require.Contains(t, details, "Last path switch: 1970-01-01T00:00:01Z (failover)")
	require.Contains(t, details, "Last successful probe: 1970-01-01T00:00:02Z")
	require.Contains(t, formatPaths(paths, member[1:], target.Addresses.IPv6, false), "No preferred path.")
}

func TestStatusDetails(t *testing.T) {
	ep := waysplice.Endpoint{Network: "udp", Address: netip.MustParseAddrPort("[2001:db8::3]:12345")}
	st := localapi.Snapshot{
		Advertised: []waysplice.Endpoint{ep},
		Node:       waysplice.ControlStatus{UpstreamPeer: waysplice.PeerID{3}, Groups: []string{"site"}},
		Forwards: []localapi.ForwardStatus{{
			Direction: "mesh_to_host", Protocol: "udp", Listen: netip.MustParseAddrPort("[fd13::1]:53"),
			Target: netip.MustParseAddrPort("127.0.0.1:5353"), ProxyProtocol: "v2",
		}},
	}
	st.Node.Firewall.DefaultOutbound = true
	st.Node.LookupTimeouts = 2
	brief, verbose := formatStatus(st, false), formatStatus(st, true)
	require.Contains(t, brief, "Groups: site")
	require.Contains(t, brief, "outbound=allow (default)")
	require.NotContains(t, brief, "Advertised:")
	require.Contains(t, brief, "Upstream: "+st.Node.UpstreamPeer.String()[:12]+"\n")
	require.Contains(t, verbose, "Advertised: udp://[2001:db8::3]:12345")
	require.Contains(t, verbose, "Upstream: "+st.Node.UpstreamPeer.String())
	require.Contains(t, verbose, "lookup_timeouts=2")
	require.Contains(t, verbose, "Forward mesh_to_host udp: [fd13::1]:53 -> 127.0.0.1:5353  proxy_protocol=v2")
}

func TestLookupDestinationPaths(t *testing.T) {
	d := localapi.Destination{IP: netip.MustParseAddr("10.13.0.2"), Kind: "primary"}
	d.LastLookupFailure = "query timed out"
	require.Contains(t, formatLookup(&d, true), "Last lookup: query timed out")
	d.LastLookupFailure = ""
	peer := waysplice.PeerID{2}
	target := pki.Addresses{IPv4: d.IP}
	hop := waysplice.RelayHop{
		Addresses: pki.Addresses{IPv4: netip.MustParseAddr("10.13.0.3")},
		Transport: "tcp", Endpoint: netip.MustParseAddrPort("192.0.2.3:4242"),
	}
	d.Paths = []waysplice.DestinationPath{
		{PathStatus: waysplice.PathStatus{
			Peer: peer, Addresses: target, Groups: []string{"site"}, Transport: "relay", Active: true,
			Circuit: []waysplice.PeerID{{1}, {3}, peer}, FirstHop: &hop,
		}},
		{
			PathStatus: waysplice.PathStatus{
				Peer: peer, Addresses: target, Transport: "udp", Outgoing: true,
				Endpoint: netip.MustParseAddrPort("[2001:db8::2]:12345"),
			},
			Eligible: true, Selected: true,
		},
	}
	d.Path = &d.Paths[0].PathStatus
	result := strings.Join(strings.Fields(formatLookup(&d, false)), " ")
	require.Contains(t, result, "Peer groups: site")
	require.Contains(t, result, "Member: 10.13.0.2 Established paths: 2")
	require.Contains(t, result, "preferred not authorized relay via tcp IPv4 inbound local -> 10.13.0.3 -> 10.13.0.2")
	require.Contains(t, result, "First hop: tcp://192.0.2.3:4242")
	require.Contains(t, result, "standby selected udp IPv6 outbound [2001:db8::2]:12345")
}
