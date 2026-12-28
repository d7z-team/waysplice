package waysplice

import (
	"encoding/binary"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"gopkg.d7z.net/waysplice/firewall"
	"gopkg.d7z.net/waysplice/pki"

	"github.com/stretchr/testify/require"
)

func TestChaosFirewallAcrossRelay(t *testing.T) {
	f := newFixture(t, "tcp", "both", "udp")
	for i := range f.opts {
		f.cfg.Members[i].Restricted = true
		f.opts[i].Firewall = firewall.Config{}
	}
	f.link(0, 1)
	f.link(1, 2)
	f.cfg.Members[1].Transit = true
	f.opts[1].Firewall.Outbound = []firewall.Rule{}
	lan := netip.MustParsePrefix("192.0.2.0/24")
	vip := netip.MustParseAddr("10.13.0.200")
	gw := &f.cfg.Members[2]
	gw.RoutedPrefixes, gw.AnycastIPs = []netip.Prefix{lan}, []netip.Addr{vip}
	f.opts[2].Auth.Certificates = f.issue(gw.IPv4, pki.Scope{RoutedPrefixes: gw.RoutedPrefixes, AnycastIPs: gw.AnycastIPs})
	f.start()
	client, relay, gateway := f.nodes[0], f.nodes[1], f.nodes[2]
	require.NoError(t, client.ConnectPeerID(t.Context(), relay.ID()))
	require.NoError(t, gateway.ConnectPeerID(t.Context(), relay.ID()))
	require.NoError(t, client.ConnectPeerID(t.Context(), gateway.ID()))
	path, ok := client.PreferredPath(gateway.ID())
	require.True(t, ok)
	require.Equal(t, []PeerID{client.ID(), relay.ID(), gateway.ID()}, path.Circuit)

	delivered := make(chan []byte, 8)
	receive := IPPortOptions{Deliver: func(_ PeerID, data []byte) { delivered <- data }}
	a, err := client.OpenIPPort(receive)
	require.NoError(t, err)
	b, err := gateway.OpenIPPort(receive)
	require.NoError(t, err)
	_, err = relay.OpenIPPort(receive)
	require.NoError(t, err)
	expect := func(want []byte) {
		t.Helper()
		select {
		case got := <-delivered:
			require.Equal(t, want, got)
		case <-time.After(3 * time.Second):
			t.Fatal("no packet received")
		}
	}
	request := func(dst netip.Addr) {
		t.Helper()
		require.NoError(t, a.WriteIP(gateway.ID(), testUDP4(f.ips[0], dst, 8100, 53)))
	}
	request(gw.IPv4)
	require.Eventually(t, func() bool { return b.Stats().FirewallInbound == 1 }, 3*time.Second, time.Millisecond)
	local := firewall.Config{Inbound: []firewall.Rule{{Proto: "udp", Peer: client.ID().String(), Port: "53", LocalCIDR: "any"}}}
	require.NoError(t, gateway.ApplyFirewall(local))
	request(vip)
	expect(testUDP4(f.ips[0], vip, 8100, 53))

	host := netip.MustParseAddr("192.0.2.5")
	reply := testUDP4(host, f.ips[0], 53, 8100)
	request(host)
	require.NoError(t, b.WriteIP(client.ID(), reply))
	require.Eventually(t, func() bool { return b.Stats().FirewallForward == 2 }, time.Second, time.Millisecond)
	require.Zero(t, b.Stats().FirewallOutbound)
	require.Empty(t, delivered)

	allow := local
	allow.Forward = []firewall.Rule{{Direction: firewall.ForwardIn, Proto: "udp", Port: "53", Peer: client.ID().String(), LocalCIDR: lan.String()}}
	require.NoError(t, gateway.ApplyFirewall(allow))
	request(host)
	expect(testUDP4(f.ips[0], host, 8100, 53))
	require.NoError(t, b.WriteIP(client.ID(), reply))
	expect(reply)

	require.NoError(t, gateway.ApplyFirewall(local))
	require.NoError(t, b.WriteIP(client.ID(), reply))
	require.Eventually(t, func() bool { return gateway.ControlStatus().Firewall.DroppedForward == 3 }, time.Second, time.Millisecond)
	require.Zero(t, relay.ControlStatus().Firewall)
}

func TestChaosFirewallGrantChange(t *testing.T) {
	f := newFixture(t, "tcp", "tcp")
	f.opts[0].Auth.Certificates = f.issue(f.ips[0], pki.Scope{Groups: []string{"Clients", "Ops"}})
	f.opts[0].Firewall = firewall.Config{Outbound: []firewall.Rule{{Proto: "udp", Port: "53", Peer: "any"}}}
	f.opts[1].Firewall = firewall.Config{Outbound: []firewall.Rule{}, Inbound: []firewall.Rule{{Proto: "udp", Port: "53", Groups: []string{"Clients", "Ops"}}}}
	var paused atomic.Bool
	f.opts[1].InboundPolicy = func(PeerID, netip.Addr, netip.Addr) bool { return !paused.Load() }
	f.start()
	client, server := f.nodes[0], f.nodes[1]
	a, b := f.ips[0], f.ips[1]
	request := testUDP4(a, b, 8192, 53)
	reply := testUDP4(b, a, 53, 8192)
	in := make(chan PeerID, 8)
	atClient, err := client.OpenIPPort(IPPortOptions{Deliver: func(id PeerID, _ []byte) { in <- id }})
	require.NoError(t, err)
	submissions := make(chan TransmitResult, 8)
	atServer, err := server.OpenIPPort(IPPortOptions{Deliver: func(id PeerID, _ []byte) { in <- id }, ObserveTransmit: func(r TransmitResult) { submissions <- r }})
	require.NoError(t, err)
	send := func() {
		t.Helper()
		require.NoError(t, atClient.WriteIP(server.id, request))
	}
	send()
	require.Eventually(t, func() bool { return len(in) == 1 }, 3*time.Second, time.Millisecond)
	require.Equal(t, client.id, <-in)
	require.Equal(t, 1, server.ControlStatus().Firewall.ActiveFlows)
	require.NoError(t, atServer.WriteIP(client.id, reply))
	require.Eventually(t, func() bool { return len(in) == 1 && len(submissions) == 1 }, time.Second, time.Millisecond)
	require.NoError(t, (<-submissions).Err)
	require.Equal(t, server.id, <-in)
	path, ok := server.PreferredPath(client.id)
	require.True(t, ok)
	require.Equal(t, []string{"Clients", "Ops"}, path.Groups)
	path.Groups[0] = "changed"
	status := client.ControlStatus()
	status.Groups[0] = "changed"
	require.Equal(t, "Clients", client.ControlStatus().Groups[0])
	paused.Store(true)
	send()
	require.Eventually(t, func() bool { return atServer.Stats().RejectedInbound == 1 }, time.Second, time.Millisecond)
	require.Zero(t, atServer.Stats().FirewallInbound)
	paused.Store(false)
	require.NoError(t, client.ReloadCertificates(t.Context(), f.issue(a, pki.Scope{Groups: []string{"Clients"}})))
	require.Eventually(t, func() bool { _, ok := server.PreferredPath(client.id); return !ok }, 2*time.Second, time.Millisecond)
	send()
	require.Eventually(t, func() bool { return atServer.Stats().FirewallInbound == 1 }, 3*time.Second, time.Millisecond)
	require.NoError(t, atServer.WriteIP(client.id, reply))
	require.Eventually(t, func() bool { return len(submissions) == 1 }, time.Second, time.Millisecond)
	require.ErrorIs(t, (<-submissions).Err, ErrFirewallDenied)
	require.Empty(t, in)
	require.EqualValues(t, 1, server.ControlStatus().Firewall.DroppedOutbound)
	require.NoError(t, client.ReloadCertificates(t.Context(), f.issue(a, pki.Scope{Groups: []string{"Clients", "Ops"}})))
	send()
	require.Eventually(t, func() bool { return atServer.Stats().FirewallInbound == 2 }, time.Second, time.Millisecond)
	path, ok = server.PreferredPath(client.id)
	require.True(t, ok)
	require.Equal(t, []string{"Clients"}, path.Groups)
	require.NoError(t, server.ApplyFirewall(firewall.Config{Inbound: []firewall.Rule{{Proto: "udp", Port: "53", Groups: []string{"Clients"}}}}))
	send()
	require.Eventually(t, func() bool { return len(in) == 1 }, time.Second, time.Millisecond)
	require.Equal(t, client.id, <-in)
}

func TestChaosFirewallWhileShaping(t *testing.T) {
	f := newFixture(t, "tcp", "tcp")
	f.cfg.Members[0].BytesPerSecond = 1
	f.opts[0].Firewall = firewall.Config{}
	f.start()
	a, b := f.nodes[0], f.nodes[1]
	require.NoError(t, a.ConnectPeerID(t.Context(), b.id))
	out, results, in := queueShapedPackets(t, a, b, b.Addresses().IPv4, "in flight", "queued")
	// Only the third packet in the same queue survives the policy change.
	dns := testUDP4(f.ips[0], f.ips[1], 8192, 53)
	require.NoError(t, out.WriteIP(b.id, dns))
	require.NoError(t, a.ApplyFirewall(firewall.Config{
		Outbound: []firewall.Rule{{Proto: "udp", Port: "53", Peer: "any"}},
	}))
	require.Eventually(t, func() bool { return len(results) == 2 }, time.Second, time.Millisecond)
	for range 2 {
		require.ErrorIs(t, (<-results).Err, ErrFirewallDenied)
	}
	require.EqualValues(t, 2, out.Stats().FirewallOutbound)
	require.Empty(t, in)
	f.cfg.Members[0].BytesPerSecond = 0
	require.NoError(t, a.ApplyTopology(t.Context(), f.cfg))
	require.Eventually(t, func() bool { return len(results) == 1 && len(in) == 1 }, time.Second, time.Millisecond)
	require.NoError(t, (<-results).Err)
	require.Equal(t, string(dns[20:]), <-in)
	require.NoError(t, a.ApplyFirewall(firewall.Config{}))
	require.NoError(t, out.WriteIP(b.id, testIPv4(f.ips[0], f.ips[1], "fresh")))
	require.Eventually(t, func() bool { return len(in) == 1 }, time.Second, time.Millisecond)
	require.Equal(t, "fresh", <-in)
}

func TestFirewallPerMulticastRecipient(t *testing.T) {
	f := newFixture(t, "tcp", "tcp", "tcp")
	group := netip.MustParseAddr("239.1.2.3")
	f.cfg.EnableMulticast = true
	for i := 1; i < 3; i++ {
		f.cfg.Members[i].MulticastGroups = []netip.Addr{group}
	}
	f.opts[1].Auth.Certificates = f.issue(f.ips[1], pki.Scope{Groups: []string{"Receivers"}})
	f.opts[0].Firewall = firewall.Config{Outbound: []firewall.Rule{{Proto: "any", Groups: []string{"Receivers"}}}}
	f.start()
	received := make(chan PeerID, 2)
	for _, n := range f.nodes[1:] {
		_, err := n.OpenIPPort(IPPortOptions{Deliver: func(PeerID, []byte) { received <- n.id }})
		require.NoError(t, err)
	}
	out, err := f.nodes[0].OpenIPPort(IPPortOptions{Deliver: func(PeerID, []byte) {}})
	require.NoError(t, err)
	require.NoError(t, out.WriteIP(PeerID{}, testIPv4(f.ips[0], group, "data")))
	require.Eventually(t, func() bool { return out.Stats().FirewallOutbound == 1 && len(received) == 1 }, 3*time.Second, time.Millisecond)
	require.Equal(t, f.nodes[1].id, <-received)
}

func TestFilteredDatagramFallback(t *testing.T) {
	f := newFixture(t, "udp", "udp")
	f.opts[1].Probe.Interval = time.Hour
	rule := []firewall.Rule{{Proto: "tcp", Peer: "any", Port: "443"}}
	f.opts[0].Firewall = firewall.Config{Outbound: rule}
	f.opts[1].Firewall = firewall.Config{Inbound: rule, Outbound: []firewall.Rule{}}
	f.start()
	client, server := f.nodes[0], f.nodes[1]
	require.NoError(t, client.ConnectPeerID(t.Context(), server.ID()))
	results := make(chan TransmitResult, 2)
	got := make(chan []byte, 1)
	opts := IPPortOptions{
		Deliver:         func(_ PeerID, b []byte) { got <- b },
		ObserveTransmit: func(r TransmitResult) { results <- r },
	}
	out, err := client.OpenIPPort(opts)
	require.NoError(t, err)
	in, err := server.OpenIPPort(opts)
	require.NoError(t, err)
	syn := testIPv4(f.ips[0], f.ips[1], string(make([]byte, 20)))
	syn[9], syn[32], syn[33] = 6, 5<<4, 2
	binary.BigEndian.PutUint16(syn[20:], 9090)
	binary.BigEndian.PutUint16(syn[22:], 80)
	require.NoError(t, out.WriteIP(server.ID(), syn))
	require.Eventually(t, func() bool { return len(results) == 1 }, time.Second, time.Millisecond)
	require.ErrorIs(t, (<-results).Err, ErrFirewallDenied)
	binary.BigEndian.PutUint16(syn[22:], 443)
	openFlow := func() {
		t.Helper()
		require.NoError(t, out.WriteIP(server.ID(), syn))
		require.Eventually(t, func() bool { return len(results) == 1 && len(got) == 1 }, 3*time.Second, time.Millisecond)
		require.NoError(t, (<-results).Err)
		require.Equal(t, syn, <-got)
	}

	rst := testIPv4(f.ips[1], f.ips[0], string(make([]byte, 4096)))
	rst[9], rst[32], rst[33] = 6, 5<<4, 4
	binary.BigEndian.PutUint16(rst[20:], 443)
	binary.BigEndian.PutUint16(rst[22:], 9090)
	openFlow()
	s := server.preferredSession(client.ID(), true)
	reset := func() {
		t.Helper()
		// Force a QUIC size rejection after the reset consumes its return allowance.
		s.budget.Store(int64(len(rst)))
		require.NoError(t, in.WriteIP(client.ID(), rst))
	}
	reset()
	require.Eventually(t, func() bool { return len(results) == 1 && len(got) == 1 }, 3*time.Second, time.Millisecond)
	require.NoError(t, (<-results).Err)
	require.Equal(t, rst, <-got)
	require.Zero(t, client.ControlStatus().Firewall.ActiveFlows)
	require.Zero(t, server.ControlStatus().Firewall.ActiveFlows)
	path, ok := server.PreferredPath(client.ID())
	require.True(t, ok)
	require.Positive(t, path.StreamFallbacks)

	// Replace the policy between QUIC's rejection and the stream write.
	openFlow()
	func() {
		s.ipStreamMu.Lock()
		defer s.ipStreamMu.Unlock()
		reset()
		require.Eventually(t, func() bool { return s.overflow.Load() > path.StreamFallbacks }, time.Second, time.Millisecond)
		require.NoError(t, server.ApplyFirewall(firewall.Config{Outbound: []firewall.Rule{}}))
	}()
	require.Eventually(t, func() bool { return len(results) == 1 }, time.Second, time.Millisecond)
	require.ErrorIs(t, (<-results).Err, ErrFirewallDenied)
	require.EqualValues(t, 1, in.Stats().SentPackets)
}
