package service

import (
	"net/netip"
	"path/filepath"
	"runtime"
	"testing"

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
