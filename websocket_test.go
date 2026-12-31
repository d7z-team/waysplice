package waysplice

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"gopkg.d7z.net/waysplice/internal/testutil"

	"github.com/stretchr/testify/require"
)

func TestWebSocketSession(t *testing.T) {
	for _, scheme := range []string{"ws", "wss"} {
		t.Run(scheme, func(t *testing.T) {
			f := newFixture(t, "", "")
			proxy := httptest.NewUnstartedServer(nil)
			defer proxy.Close()
			endpoint := "http://" + proxy.Listener.Addr().String()
			if scheme == "wss" {
				target, err := url.Parse(endpoint)
				require.NoError(t, err)
				gateway := testutil.HTTPS(t, httputil.NewSingleHostReverseProxy(target))
				endpoint = gateway.URL
			}
			url := "ws" + strings.TrimPrefix(endpoint, "http") + "/mesh"
			f.opts[0].Auth.TrustedWebSockets = []string{url, url + "/redirect"}
			f.opts[0].UpstreamPeer = f.cfg.Members[1].ID
			f.opts[0].PathPolicy.Peers = map[netip.Addr]PathMode{f.ips[1]: StaticOnly}
			f.opts[1].Transport.ALPN = []string{"alternate", "waysplice-mesh/1"}
			f.start()
			hub := f.nodes[1]
			mux := http.NewServeMux()
			mux.HandleFunc("/mesh", hub.ServeWebSocket)
			mux.Handle("/mesh/redirect", http.RedirectHandler("/mesh", http.StatusFound))
			proxy.Config.Handler = mux
			proxy.Start()
			a := f.nodes[0]
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			if scheme == "ws" {
				require.NoError(t, a.ConnectPeerID(ctx, hub.ID()))
			}
			id, err := a.ConnectWebSocket(ctx, url)
			require.NoError(t, err)
			require.Equal(t, hub.ID(), id)
			require.False(t, a.WebSocketDialNeeded(id, url))
			require.Len(t, a.Paths(), 1)
			path, ok := a.PreferredPath(id)
			require.True(t, ok)
			require.Equal(t, scheme, path.Transport)
			require.True(t, path.Outgoing)
			require.Equal(t, "static", path.Preference)
			require.Equal(t, strings.TrimPrefix(strings.TrimPrefix(endpoint, "https://"), "http://"), path.Endpoint.String())
			require.Equal(t, "waysplice-mesh/1", path.ALPN)
			in := make(chan []byte, 1)
			_, err = hub.OpenIPPort(IPPortOptions{Deliver: func(_ PeerID, b []byte) { in <- bytes.Clone(b) }})
			require.NoError(t, err)
			out, err := a.OpenIPPort(IPPortOptions{Deliver: func(PeerID, []byte) {}})
			require.NoError(t, err)
			data := testIPv4(f.ips[0], f.ips[1], "websocket")
			require.NoError(t, out.WriteIP(id, data))
			select {
			case got := <-in:
				require.Equal(t, data, got)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			_, err = a.ConnectWebSocket(ctx, url+"/redirect")
			require.ErrorContains(t, err, "302")
			require.False(t, a.WebSocketDialNeeded(id, url+"-other"))
			_, err = a.ConnectWebSocket(ctx, url+"-other")
			require.ErrorIs(t, err, ErrPathPolicy)
			require.NoError(t, a.SetPeerPathPolicy(id, Blocked))
			require.False(t, a.WebSocketDialNeeded(id, url))
			_, err = a.ConnectWebSocket(ctx, url)
			require.ErrorIs(t, err, ErrPathPolicy)
		})
	}
}

func TestWebSocketServerIdentity(t *testing.T) {
	f := newFixture(t, "", "")
	srv := testutil.HTTPS(t, http.NotFoundHandler())
	raw := "wss://unrelated.invalid/mesh"
	f.opts[0].Transport.LookupIP = func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
	f.opts[0].Transport.DialTCP = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
	}
	f.opts[0].Auth.TrustedWebSockets = []string{raw}
	f.start()
	_, err := f.nodes[0].ConnectWebSocket(t.Context(), raw)
	var mismatch x509.HostnameError
	require.ErrorAs(t, err, &mismatch)
}

func TestWebSocketUpstreamPin(t *testing.T) {
	f := newFixture(t, "", "", "")
	proxy := httptest.NewUnstartedServer(nil)
	defer proxy.Close()
	raw := "ws://hub.example/mesh"
	f.opts[0].Auth.TrustedWebSockets = []string{raw}
	f.opts[0].UpstreamPeer = f.cfg.Members[1].ID
	f.opts[0].Transport.LookupIP = func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.IPv6Loopback()}, nil
	}
	f.opts[0].Transport.DialTCP = func(ctx context.Context, network, _ string) (net.Conn, error) {
		if network != "tcp6" {
			return nil, errors.New("unexpected retry after peer identity mismatch")
		}
		return (&net.Dialer{}).DialContext(ctx, "tcp4", proxy.Listener.Addr().String())
	}
	f.start()
	other := f.nodes[2]
	proxy.Config.Handler = http.HandlerFunc(other.ServeWebSocket)
	proxy.Start()
	_, err := f.nodes[0].ConnectWebSocket(t.Context(), raw)
	require.ErrorIs(t, err, ErrPathPolicy)
	require.Empty(t, other.Paths())
}
