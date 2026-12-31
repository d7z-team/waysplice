package service

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/examples/demo"

	"github.com/coder/websocket"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/stretchr/testify/require"
)

func TestTransportSettings(t *testing.T) {
	p := testProfile(t, `transport: {alpn: [lab/1]}
static_peers: ['wss://edge.example/mesh', 'tcp://[2001:0db8::1]:443', 'wss://edge.example:443/mesh', 'udp://192.0.2.1:4242']`)
	info, err := InspectProfile(t.Context(), p)
	require.NoError(t, err)
	require.Equal(t, ALPNList{"lab/1"}, info.Settings(NodeOverrides{}).TLS.ALPN)
	require.Equal(t, []string{"wss://edge.example/mesh", "tcp://[2001:db8::1]:443", "udp://192.0.2.1:4242"}, info.Entrypoints)
	p.Overrides.TLS = &TLSOptions{ALPN: ALPNList{"lab/2", "lab/1"}}
	data, err := p.ExportYAML()
	require.NoError(t, err)
	imported, err := ReadProfile(bytes.NewReader(data))
	require.NoError(t, err)
	info, err = InspectProfile(t.Context(), imported)
	require.NoError(t, err)
	require.Equal(t, p.Overrides.TLS.ALPN, info.Settings(NodeOverrides{}).TLS.ALPN)
	p.Overrides = NodeOverrides{}
	for _, bad := range []string{
		"transport: {alpn: ['a','a']}",
		"transport: {alpn: ['']}",
		"transport: {alpn: [null, 'lab/1']}",
		"transport: {listen: {ws: ['wss://127.0.0.1:8080/mesh']}}",
		"transport: {listen: {ws: ['ws://localhost:8080/mesh']}}",
		"transport: {listen: {tcp: ['0.0.0.0:8080'], ws: ['ws://127.0.0.1:8080/mesh']}}",
		"transport: {udp_fallback: '127.0.0.1:8443'}",
		"transport: {listen: {tcp: ['127.0.0.1:0']}, tcp_fallback: '127.0.0.1:8443'}",
		"static_peers: ['ws://user@example.net/']",
		"static_peers: ['wss://10.13.0.1/mesh']",
		"static_peers: ['ws://example.net:0']",
		"static_peers: ['ws://2001:db8::1:443/mesh']",
	} {
		p.Config = []byte(bad)
		_, err = InspectProfile(t.Context(), p)
		require.Error(t, err, bad)
	}
}

func TestTransportAndForwardBindings(t *testing.T) {
	p := testProfile(t, "transport: {listen: {ws: ['ws://127.0.0.1:8080/mesh'], udp: ['[::]:4242']}}")
	p.Mode = ModeForward
	p.Forwards = []ForwardRule{
		{Direction: ForwardMeshToHost, Protocol: "tcp", Listen: ":8080", Target: "127.0.0.1:80"},
		{Direction: ForwardHostToMesh, Protocol: "tcp", Listen: "127.0.0.2:8080", Target: "10.13.0.1:80"},
		{Direction: ForwardHostToMesh, Protocol: "udp", Listen: "[::1]:0", Target: "[fd13::1]:53"},
	}
	opts := Options{Profile: func() *Profile { return p }}
	require.NoError(t, Check(t.Context(), "", opts))
	p.Forwards[1].Listen = "0.0.0.0:8080"
	require.ErrorContains(t, Check(t.Context(), "", opts), "tcp 0.0.0.0:8080 overlaps transport.listen")
	p.Forwards[1].Listen = "127.0.0.1:0"
	p.Forwards[2].Listen = "[::1]:4242"
	require.ErrorContains(t, Check(t.Context(), "", opts), "udp [::1]:4242 overlaps transport.listen")
}

func TestFallbackBindings(t *testing.T) {
	dir := t.TempDir()
	opts, err := demo.NodeOptions(demo.NewHost(1))
	require.NoError(t, err)
	require.NoError(t, demo.WriteCredentials(dir, opts[0].Auth))
	file := filepath.Join(dir, "node.yml")
	write := func(transport string) {
		t.Helper()
		require.NoError(t, os.WriteFile(file, []byte("transport:\n"+transport), 0o600))
	}
	for _, protocol := range []string{"tcp", "udp"} {
		field := "  " + protocol + "_fallback: '127.0.0.1:8443'\n"
		write("  listen: {" + protocol + ": ['0.0.0.0:8443']}\n" + field)
		require.ErrorContains(t, Check(t.Context(), file, Options{}), "own listener")
		write("  listen: {}\n" + field)
		require.ErrorContains(t, Check(t.Context(), file, Options{}), "matching listener")
	}
	write("  listen: {tcp: ['127.0.0.1:0'], udp: ['127.0.0.1:0']}\n  tcp_fallback: '127.0.0.1:8443'\n  udp_fallback: '127.0.0.1:8443'")
	exported, err := ExportConfig(file, true)
	require.NoError(t, err)
	p, err := ReadProfile(bytes.NewReader(exported))
	require.NoError(t, err)
	info, err := InspectProfile(t.Context(), p)
	require.NoError(t, err)
	require.Len(t, info.Settings(NodeOverrides{}).Listen.List(), 2)
}

func TestWebSocketBindFailureReleasesListeners(t *testing.T) {
	busy, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer busy.Close()
	first, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	require.NoError(t, first.Close())
	p := testProfile(t, fmt.Sprintf("transport: {listen: {tcp: ['%s'], ws: ['ws://%s/mesh']}}", first.Addr(), busy.Addr()))
	opts := Options{Profile: func() *Profile { return p }}
	_, err = Start(t.Context(), "", opts)
	require.ErrorContains(t, err, "transport.listen.ws")
	require.NoError(t, busy.Close())
	s, err := Start(t.Context(), "", opts)
	require.NoError(t, err)
	require.NoError(t, s.Close())
}

func TestSharedBackend(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	hosts := []demo.Host{demo.NewHost(1), demo.NewHost(2)}
	opts, err := demo.NodeOptions(hosts...)
	require.NoError(t, err)
	dir := t.TempDir()
	require.NoError(t, demo.WriteCredentials(dir, opts[0].Auth))
	file := filepath.Join(dir, "node.yml")
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, r.Proto) })
	backend := httptest.NewTLSServer(handler)
	defer backend.Close()
	udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer udp.Close()
	h3 := &http3.Server{TLSConfig: &tls.Config{Certificates: backend.TLS.Certificates}, Handler: handler, QUICConfig: &quic.Config{Versions: []quic.Version{quic.Version1, quic.Version2}}}
	defer h3.Close()
	go func() { _ = h3.Serve(udp) }()
	config := fmt.Sprintf(`interface: {mode: none}
transport:
  listen: {tcp: ['127.0.0.1:0'], udp: ['127.0.0.1:0']}
  tcp_fallback: '%s'
  udp_fallback: '%s'
`, backend.Listener.Addr(), udp.LocalAddr())
	require.NoError(t, os.WriteFile(file, []byte(config), 0o600))
	hub, err := Start(ctx, file, Options{})
	require.NoError(t, err)
	t.Cleanup(func() { <-hub.Done() })
	endpoints := hub.config.listeners
	require.Len(t, endpoints, 2)
	root := x509.NewCertPool()
	root.AddCert(backend.Certificate())
	checkHTTP := func(tr http.RoundTripper, addr netip.AddrPort, protocol string) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+addr.String(), nil)
		require.NoError(t, err)
		resp, err := tr.RoundTrip(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		data, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		require.Equal(t, protocol, string(data))
	}
	for _, v := range []quic.Version{quic.Version1, quic.Version2} {
		tr := &http3.Transport{TLSClientConfig: &tls.Config{RootCAs: root}, QUICConfig: &quic.Config{Versions: []quic.Version{v}}}
		checkHTTP(tr, endpoints[0].Address, "HTTP/3.0")
		require.NoError(t, tr.Close())
	}
	checkHTTP(backend.Client().Transport, endpoints[1].Address, "HTTP/1.1")
	digest := sha256.Sum256(opts[1].Auth.ClusterCA.Raw)
	tag := fmt.Sprintf("%x", digest[:8])
	opts[1].Transport.ALPN = []string{tag, "lab/1"}
	opts[1].Transport.UDP4, err = net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	node, err := waysplice.New(ctx, opts[1])
	require.NoError(t, err)
	defer node.Close()
	require.NoError(t, node.Start())
	for _, ep := range endpoints {
		id, err := node.ConnectEndpoint(ctx, ep)
		require.NoError(t, err)
		require.Equal(t, hub.node.ID(), id)
	}
	paths := node.Paths()
	require.Len(t, paths, 2)
	for _, p := range paths {
		require.Equal(t, tag, p.ALPN)
	}
	require.NoError(t, hub.Close())
	for _, ep := range endpoints {
		if ep.Network == "tcp" {
			l, err := net.Listen("tcp4", ep.Address.String())
			require.NoError(t, err)
			l.Close()
		} else {
			pc, err := net.ListenPacket("udp4", ep.Address.String())
			require.NoError(t, err)
			pc.Close()
		}
	}
}

func TestChaosWebSocketResolutionAndRecovery(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 16*time.Second)
	defer cancel()
	a, b := demo.NewHost(1), demo.NewHost(2)
	options, err := demo.NodeOptions(a, b)
	require.NoError(t, err)
	start := func() *Service {
		p := profileWithCredentials(t, options[1].Auth, "transport: {listen: {ws: ['ws://127.0.0.1:0/mesh']}}")
		t.Helper()
		s, err := Start(ctx, "", Options{Profile: func() *Profile { return p }})
		require.NoError(t, err)
		t.Cleanup(func() { <-s.Done() })
		return s
	}
	first := start()
	addr := first.config.listeners[0].Address
	require.Empty(t, first.node.AdvertisedEndpoints())
	type destination struct {
		ip     netip.Addr
		socket netip.AddrPort
	}
	var current atomic.Pointer[destination]
	current.Store(&destination{netip.MustParseAddr("192.0.2.1"), addr})
	var lookups, ipv6 atomic.Int32
	stalled := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer func() { _ = ws.CloseNow() }()
		if _, _, err := ws.Read(ctx); err == nil {
			ipv6.Add(1)
			_, _, _ = ws.Read(ctx)
		}
	}))
	defer stalled.Close()
	p := profileWithCredentials(t, options[0].Auth, `transport: {listen: {}}
dial_timeout: 1500ms
static_peers: ['ws://entry.test/mesh']
path_policy: {peers: {10.13.0.2: static-only}}
upstream_peer: `+b.ID.String())
	leaf, err := Start(ctx, "", Options{
		Profile: func() *Profile { return p },
		LookupIP: func(_ context.Context, _ *net.Dialer, _ string) ([]netip.Addr, error) {
			lookups.Add(1)
			return []netip.Addr{current.Load().ip, netip.IPv6Loopback()}, nil
		},
		DialTCP: func(ctx context.Context, d *net.Dialer, network, address string) (net.Conn, error) {
			if network == "tcp6" {
				return d.DialContext(ctx, "tcp4", stalled.Listener.Addr().String())
			}
			target := *current.Load()
			if address != netip.AddrPortFrom(target.ip, 80).String() {
				return nil, net.ErrClosed
			}
			return d.DialContext(ctx, network, target.socket.String())
		},
	})
	require.NoError(t, err)
	defer func() { require.NoError(t, leaf.Close()) }()
	online := func(hub *Service) bool {
		path, ok := leaf.node.PreferredPath(b.ID)
		_, other := hub.node.PreferredPath(a.ID)
		return ok && other && path.Transport == "ws" && path.Endpoint == hub.config.listeners[0].Address
	}
	require.Eventually(t, func() bool { return online(first) }, 4*time.Second, 10*time.Millisecond)
	require.NoError(t, first.Close())
	second := start()
	next := second.config.listeners[0].Address
	current.Store(&destination{netip.MustParseAddr("192.0.2.2"), next})
	require.Eventually(t, func() bool { return online(second) }, 8*time.Second, 10*time.Millisecond)
	view, err := leaf.Lookup(ctx, b.IPv6)
	require.NoError(t, err)
	require.Equal(t, "static-only", view.PathPolicy.Effective)
	require.Len(t, view.Paths, 1)
	require.True(t, view.Paths[0].Outgoing)
	require.Equal(t, "static", view.Paths[0].Preference)
	require.GreaterOrEqual(t, lookups.Load(), int32(2))
	require.GreaterOrEqual(t, ipv6.Load(), int32(2))
}

func TestChaosFallbackRestart(t *testing.T) {
	dir := t.TempDir()
	opts, err := demo.NodeOptions(demo.NewHost(1))
	require.NoError(t, err)
	require.NoError(t, demo.WriteCredentials(dir, opts[0].Auth))
	path := filepath.Join(dir, "node.yml")
	backend, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	address := backend.Addr().String()
	defer backend.Close()
	config := "interface: {mode: none}\ntransport: {listen: {tcp: ['127.0.0.1:0']}, tcp_fallback: '" + address + "'}"
	require.NoError(t, os.WriteFile(path, []byte(config), 0o600))
	s, err := Start(t.Context(), path, Options{})
	require.NoError(t, err)
	t.Cleanup(func() { <-s.Done() })
	connect := func() *net.TCPConn {
		conn, err := net.Dial("tcp4", s.config.listeners[0].Address.String())
		require.NoError(t, err)
		require.NoError(t, conn.SetDeadline(time.Now().Add(4*time.Second)))
		_, err = conn.Write([]byte("request"))
		require.NoError(t, err)
		return conn.(*net.TCPConn)
	}
	require.NoError(t, backend.Close())
	checkClosed := func(conn net.Conn) {
		t.Helper()
		defer conn.Close()
		_, err := conn.Read(make([]byte, 1))
		require.Error(t, err)
		require.False(t, os.IsTimeout(err), "connection was left open")
	}
	checkClosed(connect())
	backend, err = net.Listen("tcp4", address)
	require.NoError(t, err)
	defer backend.Close()
	client := connect()
	defer client.Close()
	require.NoError(t, backend.(*net.TCPListener).SetDeadline(time.Now().Add(3*time.Second)))
	peer, err := backend.Accept()
	require.NoError(t, err)
	defer peer.Close()
	require.NoError(t, peer.SetDeadline(time.Now().Add(4*time.Second)))
	require.NoError(t, peer.(*net.TCPConn).CloseWrite())
	got, err := io.ReadAll(client)
	require.NoError(t, err)
	require.Empty(t, got)
	_, err = client.Write([]byte("tail"))
	require.NoError(t, err)
	require.NoError(t, client.CloseWrite())
	got, err = io.ReadAll(peer)
	require.NoError(t, err)
	require.Equal(t, "requesttail", string(got))
	pending := connect()
	active, err := backend.Accept()
	require.NoError(t, err)
	defer active.Close()
	results := make(chan error, 4)
	for range cap(results) {
		go func() { results <- s.Close() }()
	}
	for range cap(results) {
		require.NoError(t, <-results)
	}
	checkClosed(pending)
}
