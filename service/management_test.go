package service

import (
	"encoding/binary"
	"net"
	"net/netip"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/examples/demo"
	"gopkg.d7z.net/waysplice/service/localapi"

	"github.com/stretchr/testify/require"
)

func TestRouteDiagnostics(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("Unix management socket required")
	}
	t.Setenv("GOTMPDIR", "/tmp")
	ctx := t.Context()
	self := demo.NewHost(2)
	self.CertificateRoutes = []netip.Prefix{netip.MustParsePrefix("172.30.0.0/24")}
	nodes, err := demo.NodeOptions(self)
	require.NoError(t, err)
	p := profileWithCredentials(t, nodes[0].Auth, `
transport: {listen: {}}
routes:
  advertise: [172.30.0.0/24]
  accept:
    - {prefix: 192.0.2.0/24, via: 'fd13::3'}
    - {prefix: '::/0'}
`)
	api := localapi.Client{SocketPath: filepath.Join(t.TempDir(), "run", "node.sock")}
	s, err := Start(ctx, "", Options{Profile: func() *Profile { return p }, SocketPath: api.SocketPath})
	require.NoError(t, err)
	defer func() { require.NoError(t, s.Close()) }()

	routes, err := api.Routes(ctx)
	require.NoError(t, err)
	require.Equal(t, self.CertificateRoutes, routes.Advertise)
	site := waysplice.ImportedRoute{Prefix: netip.MustParsePrefix("192.0.2.0/24"), Via: netip.MustParseAddr("fd13::3")}
	exit := waysplice.ImportedRoute{Prefix: netip.MustParsePrefix("::/0")}
	require.ElementsMatch(t, waysplice.ImportedRoutes{site, exit}, routes.Accept)
	require.Equal(t, []waysplice.ExitStatus{{Prefix: exit.Prefix}}, routes.Exits)

	for _, tc := range []struct {
		ip, kind string
		route    *waysplice.ImportedRoute
	}{
		{"10.13.0.2", "primary", nil},
		{"fd13::3", "primary", nil},
		{"10.13.0.255", "broadcast", nil},
		{"ff02::1", "multicast", nil},
		{"10.13.0.200", "anycast", nil},
		{"192.0.2.1", "downstream", &site},
		{"2001:db8::1", "downstream", &exit},
		{"198.51.100.1", "downstream", nil},
	} {
		ip := netip.MustParseAddr(tc.ip)
		d, err := api.Lookup(ctx, ip)
		require.NoError(t, err)
		require.Equal(t, tc.kind, d.Kind, ip)
		require.Equal(t, ip == self.IPv4, d.Local, ip)
		require.Equal(t, tc.route, d.Route, ip)
		require.Nil(t, d.Gateway)
		require.Nil(t, d.Path)
		if d.Local || d.Kind != "primary" {
			err = api.Traceroute(ctx, ip, func(localapi.TraceEvent) error { t.Fatal("unexpected physical probe"); return nil })
			require.ErrorContains(t, err, "400 Bad Request", ip)
		}
	}
	_, err = api.Lookup(ctx, netip.MustParseAddr("::ffff:192.0.2.1"))
	require.ErrorContains(t, err, "400 Bad Request")
}

func TestLookupUsesDestinationGrant(t *testing.T) {
	ctx := t.Context()
	root, issuer, err := demo.NewIssuers()
	require.NoError(t, err)
	client, gateway := demo.NewHost(1), demo.NewHost(2)
	prefix := netip.MustParsePrefix("172.30.0.0/24")
	dst := prefix.Addr().Next()
	other := netip.MustParsePrefix("198.51.100.0/24")
	gateway.RoutedPrefixes = []netip.Prefix{prefix, other}
	opts, err := demo.NodeOptionsWithIssuers(root, issuer, client, gateway)
	require.NoError(t, err)
	gateway.CertificateRoutes = gateway.RoutedPrefixes
	fresh, err := demo.NodeOptionsWithIssuers(root, issuer, gateway)
	require.NoError(t, err)
	for i := range opts {
		opts[i].Topology.Automatic = true
		opts[i].Transport.UDP4, err = net.ListenPacket("udp4", "127.0.0.1:0")
		require.NoError(t, err)
		opts[i].Probe.Interval = time.Minute
	}
	opts[0].Topology.AcceptRoutes = waysplice.ImportedRoutes{{Prefix: prefix}}
	nodes, err := demo.Listen(ctx, "tcp", opts)
	require.NoError(t, err)
	for _, n := range nodes {
		t.Cleanup(func() { n.Close() })
		require.NoError(t, n.Start())
	}
	a, b := nodes[0], nodes[1]
	svc := Service{node: a, ctx: ctx}
	require.NoError(t, a.ConnectPeer(ctx, gateway.IPv4))
	require.Eventually(t, func() bool { return len(b.Paths()) == 1 }, time.Second, time.Millisecond)
	require.NoError(t, b.ReloadCertificates(ctx, fresh[0].Auth.Certificates))
	ep := waysplice.Endpoint{Network: "udp", Address: netip.MustParseAddrPort(opts[1].Transport.UDP4.LocalAddr().String())}
	require.NoError(t, a.ConnectPeerEndpoint(ctx, b.ID(), ep))
	require.Eventually(t, func() bool { d, e := svc.Lookup(ctx, dst); return e == nil && d.Gateway != nil && d.Path != nil }, 3*time.Second, 10*time.Millisecond)
	d, err := svc.Lookup(ctx, dst)
	require.NoError(t, err)
	require.Equal(t, "tcp", d.Path.Transport)
	require.Len(t, d.Paths, 2)
	require.True(t, d.Paths[0].Active)
	require.False(t, d.Paths[0].Eligible)
	require.False(t, d.Paths[0].Selected)
	require.True(t, d.Paths[1].Eligible)
	require.True(t, d.Paths[1].Selected)
	require.Equal(t, "udp", d.Paths[1].Transport)
	unmatched, err := svc.Lookup(ctx, other.Addr().Next())
	require.NoError(t, err)
	require.NotEmpty(t, unmatched.Observations)
	require.Empty(t, unmatched.Paths)
	primary, err := svc.Lookup(ctx, gateway.IPv6)
	require.NoError(t, err)
	require.Len(t, primary.Paths, 2)
	require.True(t, primary.Paths[0].Selected)
	require.True(t, primary.Paths[1].Eligible)
	require.False(t, primary.Paths[1].Selected)
	cb := make(chan waysplice.TransmitResult, 1)
	port, err := a.OpenIPPort(waysplice.IPPortOptions{Deliver: func(waysplice.PeerID, []byte) {}, ObserveTransmit: func(result waysplice.TransmitResult) { cb <- result }})
	require.NoError(t, err)
	defer port.Close()
	packet := make([]byte, 28)
	packet[0], packet[8], packet[9] = 0x45, 64, 17
	binary.BigEndian.PutUint16(packet[2:], 28)
	copy(packet[12:16], client.IPv4.AsSlice())
	copy(packet[16:20], dst.AsSlice())
	binary.BigEndian.PutUint16(packet[20:], 10000)
	binary.BigEndian.PutUint16(packet[22:], 53)
	binary.BigEndian.PutUint16(packet[24:], 8)
	require.NoError(t, port.WriteIP(waysplice.PeerID{}, packet))
	select {
	case result := <-cb:
		require.NoError(t, result.Err)
		require.Equal(t, d.Paths[1].Transport, result.Transport)
		require.Equal(t, d.Paths[1].Endpoint, result.Endpoint)
	case <-time.After(4 * time.Second):
		t.Fatal("no transmission")
	}
}
