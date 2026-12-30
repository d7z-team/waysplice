package waysplice

import (
	"context"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

func TestKeepaliveSharesDialBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t, "", "", "", "", "", "")
		for i := 1; i < len(f.opts); i++ {
			ep := Endpoint{"tcp", netip.AddrPortFrom(netip.MustParseAddr("192.0.2.1"), uint16(4242+i))}
			f.cfg.Members[i].Endpoints = []Endpoint{ep}
			if i <= 3 {
				f.link(0, i)
			}
		}
		f.opts[0].KeepalivePeers = []netip.Addr{f.ips[4], f.ips[5], f.cfg.Members[4].IPv6}
		f.opts[0].MaintenanceInterval = 2 * time.Second
		f.opts[0].DialTimeout = time.Second
		dials := make(chan string, 16)
		f.opts[0].Transport.DialTCP = func(ctx context.Context, _, addr string) (net.Conn, error) {
			dials <- addr
			<-ctx.Done()
			return nil, ctx.Err()
		}
		f.start()
		synctest.Wait()
		// The second round resumes at peer 5, immediately before peer 4's
		// other address. Both aliases must observe the first dial's backoff.
		for round, peer := range []int{4, 5, 4} {
			if round > 0 {
				advanceProbes(2 * time.Second)
			}
			require.Len(t, dials, 4)
			var got []string
			for len(dials) > 0 {
				got = append(got, <-dials)
			}
			var want []string
			for _, i := range []int{1, 2, 3, peer} {
				want = append(want, f.cfg.Members[i].Endpoints[0].Address.String())
			}
			require.ElementsMatch(t, want, got)
		}
	})
}

func TestChaosIdleKeepaliveRecovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t, "", "", "")
		f.cfg.Members[1].Transit = true
		addr := f.cfg.Members[2]
		f.opts[0].KeepalivePeers = []netip.Addr{addr.IPv4, addr.IPv6, addr.IPv4}
		f.opts[0].PathPolicy.Peers = map[netip.Addr]PathMode{addr.IPv6: RelayOnly}
		for i := range f.opts {
			f.opts[i].MaintenanceInterval = 0
			f.opts[i].Topology = Topology{Network: f.cfg.Network, Automatic: true, Members: []Member{f.cfg.Members[i]}}
			if i != 1 {
				f.opts[i].Auth.TrustedEntrypoints = []PeerID{f.cfg.Members[1].ID}
			}
		}
		f.start()
		a, r, b := f.nodes[0], f.nodes[1], f.nodes[2]
		advanceProbes(time.Minute)
		require.Empty(t, a.Paths())
		connectPipe(t, b, r)
		synctest.Wait()
		connectPipe(t, a, r)
		check := func() *session {
			t.Helper()
			advanceProbes(4 * time.Second)
			s := a.preferredSession(b.id, false)
			require.NotNil(t, s)
			require.Equal(t, "relay", s.kind)
			require.True(t, s.lastIPTraffic.IsZero())
			require.Len(t, a.peers[b.id].sessions, 1)
			require.Equal(t, 1, r.RelayStatus().TransitCircuits)
			return s
		}
		original := check()
		advanceProbes(2 * time.Minute)
		require.Same(t, original, check())
		original.close()
		synctest.Wait()
		require.NotSame(t, original, check())
		require.NoError(t, a.SetPeerPathPolicy(b.id, Blocked))
		advanceProbes(20 * time.Second)
		require.Nil(t, a.preferredSession(b.id, false))
		require.NoError(t, a.SetPeerPathPolicy(b.id, Auto))
		check()
		a.preferredSession(r.id, true).close()
		advanceProbes(70 * time.Second)
		require.Nil(t, a.preferredSession(b.id, false))
		connectPipe(t, a, r)
		check()
	})
}

type tcpPipe struct {
	net.Conn
	remote netip.AddrPort
}

func (c tcpPipe) RemoteAddr() net.Addr { return net.TCPAddrFromAddrPort(c.remote) }

func TestIdleKeepaliveRetriesIPv6(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t, "", "")
		ep := Endpoint{"tcp", netip.MustParseAddrPort("[2001:db8::2]:4242")}
		f.cfg.Members[1].Endpoints = []Endpoint{ep}
		f.opts[0].KeepalivePeers = []netip.Addr{f.ips[1]}
		f.opts[0].MaintenanceInterval = 0
		f.opts[0].Transport.HideEndpoints = true
		// During renumbering the old IPv6 path can outlive its advertisement.
		old := Endpoint{"tcp", netip.MustParseAddrPort("[2001:db8:1::2]:4242")}
		var calls atomic.Int32
		f.opts[0].Transport.DialTCP = func(_ context.Context, _, addr string) (net.Conn, error) {
			if addr != old.Address.String() {
				calls.Add(1)
				return nil, net.ErrClosed
			}
			client, server := net.Pipe()
			go func() {
				b := f.nodes[1]
				_, _ = b.attachTLS(b.ctx, server, f.nodes[0].id, nil, false, nil, netip.AddrPort{})
			}()
			return tcpPipe{client, old.Address}, nil
		}
		f.start()
		a, b := f.nodes[0], f.nodes[1]
		require.NoError(t, a.ConnectPeerEndpoint(t.Context(), b.id, old))
		advanceProbes(2 * time.Minute)
		original := a.preferredSession(b.id, true)
		require.Equal(t, old.Address, original.remoteEndpoint())
		before := calls.Load()
		advanceProbes(time.Minute)
		require.Equal(t, before+1, calls.Load())
		source := netip.MustParseAddr("2001:db8::1")
		a.UpdateUplinkIPv6(source)
		synctest.Wait()
		require.Equal(t, before+2, calls.Load())
		a.UpdateUplinkIPv6(source)
		advanceProbes(40 * time.Second)
		require.Equal(t, before+2, calls.Load())
		require.Same(t, original, a.preferredSession(b.id, true))
		require.Empty(t, a.AdvertisedEndpoints())
	})
}
