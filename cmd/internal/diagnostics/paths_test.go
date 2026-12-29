package diagnostics

import (
	"net/netip"
	"testing"
	"time"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/pki"

	"github.com/stretchr/testify/require"
)

func TestPathSelection(t *testing.T) {
	relay := waysplice.PathStatus{
		Peer: waysplice.PeerID{1}, Addresses: pki.Addresses{IPv4: netip.MustParseAddr("10.13.0.1"), IPv6: netip.MustParseAddr("fd13::1")},
		Transport: "udp", Active: true, Sending: true,
	}
	target := waysplice.PathStatus{
		Peer: waysplice.PeerID{2}, Addresses: pki.Addresses{IPv4: netip.MustParseAddr("10.13.0.2"), IPv6: netip.MustParseAddr("fd13::2")},
		Transport: "relay", Active: true, Sending: true, Circuit: []waysplice.PeerID{{3}, {4}, relay.Peer, {2}},
		LastSwitch: time.Unix(1, 0), SwitchReason: "failover", LastProbeSuccess: time.Unix(2, 0), PeerQueued: 3,
		FirstHop: &waysplice.RelayHop{
			Addresses: pki.Addresses{IPv4: netip.MustParseAddr("10.13.0.4"), IPv6: netip.MustParseAddr("fd13::4")},
			Transport: "tcp", Endpoint: netip.MustParseAddrPort("192.0.2.4:4242"),
		},
	}
	standby := waysplice.PathStatus{Peer: target.Peer, Addresses: target.Addresses, Transport: "tcp", Degraded: true}
	paths := []waysplice.PathStatus{target, standby, relay}
	require.Equal(t, []*waysplice.PathStatus{&target, &relay}, selectPaths(paths, netip.Addr{}, false))
	all := selectPaths(paths, netip.Addr{}, true)
	require.Equal(t, []*waysplice.PathStatus{&target, &standby, &relay}, all)
	require.Contains(t, formatPaths(paths, all, netip.Addr{}), "standby (degraded)")
	standby.Degraded = false
	standby.Sending, standby.PathQueued, standby.DeliveryBytesPerSecond = true, 2, 2048
	paths[1] = standby
	require.Equal(t, []*waysplice.PathStatus{&target, &standby, &relay}, selectPaths(paths, netip.Addr{}, false))
	member := selectPaths(paths, target.Addresses.IPv6, false)
	require.Equal(t, []*waysplice.PathStatus{&target, &standby}, member)
	details := formatPaths(paths, member, target.Addresses.IPv6)
	require.Contains(t, details, "local -> fd13::4 -> fd13::1 -> fd13::2")
	require.Contains(t, details, "tcp://192.0.2.4:4242")
	require.Contains(t, details, "Queued packets: 3")
	require.Contains(t, details, "sending  tcp")
	require.Contains(t, details, "queue=2 sent=0 B/s delivered=2.0 KiB/s")
	require.Contains(t, details, "Last path switch: 1970-01-01T00:00:01Z (failover)")
	require.Contains(t, details, "Last successful probe: 1970-01-01T00:00:02Z")
	require.Contains(t, formatPaths(paths, member[1:], target.Addresses.IPv6), "No preferred path.")
}
