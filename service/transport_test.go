package service

import (
	"context"
	"io"
	"log"
	"net"
	"net/netip"
	"slices"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/examples/demo"

	"github.com/stretchr/testify/require"
)

func TestStaticPeerRetryBackoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
		defer cancel()
		var attempts []time.Time
		var checks int
		needed := func(peer waysplice.PeerID, _ string) bool {
			require.Equal(t, waysplice.PeerID{1}, peer)
			checks++
			return checks > 1
		}
		connect := func(context.Context, string) (waysplice.PeerID, error) {
			attempts = append(attempts, time.Now())
			switch len(attempts) {
			case 7:
				return waysplice.PeerID{1}, nil
			case 9:
				cancel()
			}
			return waysplice.PeerID{}, waysplice.ErrPeerUnavailable
		}
		maintainContact(ctx, log.New(io.Discard, "", 0), "entry", "entry", needed, connect)
		require.Len(t, attempts, 9)
		for i, ceiling := range []time.Duration{2, 4, 8, 16, 30, 30, 2, 2} {
			maxWait := ceiling * time.Second
			wait := attempts[i+1].Sub(attempts[i])
			if i == 6 {
				require.Equal(t, 2*time.Second, wait)
			} else {
				require.GreaterOrEqual(t, wait, 3*maxWait/4)
				require.Less(t, wait, maxWait)
			}
		}
	})
}

func TestChaosUpstreamRecovery(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	a, h, b, x := demo.NewHost(1), demo.NewHost(2), demo.NewHost(3), demo.NewHost(4)
	options, err := demo.NodeOptions(a, h, b, x)
	require.NoError(t, err)
	start := func(i int, config string) *Service {
		t.Helper()
		p := profileWithCredentials(t, options[i].Auth, config)
		s, err := Start(ctx, "", Options{Profile: func() *Profile { return p }})
		require.NoError(t, err)
		t.Cleanup(func() { <-s.Done() })
		return s
	}
	const listen = "transport: {listen: {tcp: ['127.0.0.1:0']}}\n"
	hub := start(1, listen+"relay: true\nmax_circuits: 1\n")
	entry := "static_peers: [tcp://" + hub.config.listeners[0].Address.String() + "]\n"
	other := start(3, listen+entry+"relay: true\n")
	start(2, listen+entry)
	profile := profileWithCredentials(t, options[0].Auth, "transport: {listen: {automatic: true}}\n"+entry+
		"upstream_peer: "+h.ID.String()+"\nkeepalive_peers: ["+b.IPv4.String()+"]\n")
	var switched atomic.Bool
	leaf, err := Start(ctx, "", Options{
		Profile:    func() *Profile { return profile },
		UplinkIPv6: func() netip.Addr { return netip.MustParseAddr("2001:db8::1") },
		DialTCP: func(ctx context.Context, dialer *net.Dialer, network, addr string) (net.Conn, error) {
			if switched.Load() {
				addr = other.config.listeners[0].Address.String()
			}
			return dialer.DialContext(ctx, network, addr)
		},
	})
	require.NoError(t, err)
	defer func() { require.NoError(t, leaf.Close()) }()
	connected := func() bool {
		dst, err := leaf.Lookup(ctx, b.IPv6)
		return err == nil && dst.Path != nil && dst.PathPolicy != nil && dst.PathPolicy.Effective == "relay-only" &&
			slices.Equal(dst.Path.Circuit, []waysplice.PeerID{a.ID, h.ID, b.ID})
	}
	require.Eventually(t, connected, 5*time.Second, 10*time.Millisecond)
	status, err := leaf.Status(ctx)
	require.NoError(t, err)
	require.Empty(t, status.Advertised)
	require.Equal(t, h.ID, status.Node.UpstreamPeer)
	upstream, err := leaf.Lookup(ctx, h.IPv4)
	require.NoError(t, err)
	require.NotNil(t, upstream.PathPolicy)
	require.Equal(t, "direct-only", upstream.PathPolicy.Effective)
	require.Eventually(t, func() bool {
		_, ok := hub.node.PreferredPath(x.ID)
		return ok
	}, 3*time.Second, 10*time.Millisecond)
	require.Equal(t, 1, hub.node.RelayStatus().TransitCircuits)
	require.ErrorIs(t, leaf.node.ConnectPeer(ctx, x.IPv4), waysplice.ErrPeerUnavailable)
	owner, ok := leaf.node.LookupPeer(x.IPv4)
	require.True(t, ok)
	require.Equal(t, x.ID, owner)

	// A forwarded port can switch to a different, fully authorized relay.
	switched.Store(true)
	require.NoError(t, hub.node.SetPeerPathPolicy(a.ID, waysplice.Blocked))
	require.Eventually(t, func() bool {
		return leaf.node.ControlStatus().DialFailures > status.Node.DialFailures
	}, 3*time.Second, 10*time.Millisecond)
	require.Empty(t, leaf.node.Paths())
	require.Error(t, leaf.node.ConnectPeerID(ctx, b.ID))
	_, err = leaf.node.ConnectEndpoint(ctx, other.config.listeners[0])
	require.ErrorIs(t, err, waysplice.ErrPathPolicy)

	require.NoError(t, hub.node.SetPeerPathPolicy(a.ID, waysplice.Auto))
	switched.Store(false)
	require.Eventually(t, connected, 6*time.Second, 10*time.Millisecond)
}

func TestUplinkRecoveryRechecksUDP(t *testing.T) {
	opts, err := demo.NodeOptions(demo.NewHost(1), demo.NewHost(2))
	require.NoError(t, err)
	opts[0].Probe.Interval = time.Hour
	nodes, err := demo.Listen(t.Context(), "udp", opts)
	require.NoError(t, err)
	a, b := nodes[0], nodes[1]
	defer a.Close()
	defer b.Close()
	route := uplinkRoute{index: 4, mtu: 1500}
	c := config{
		listeners: opts[0].Topology.Members[0].Endpoints,
		host:      Options{UplinkChanges: make(chan struct{})},
		sampleUplink: func(ipv6 bool) uplinkRoute {
			require.False(t, ipv6)
			return route
		},
	}
	refresh := c.initUplinkMonitor(t.Context(), a)
	require.NoError(t, b.Start())
	require.NoError(t, a.Start())
	require.NoError(t, a.ConnectPeerID(t.Context(), b.ID()))
	require.Eventually(t, func() bool {
		_, ok := b.PreferredPath(a.ID())
		return ok
	}, time.Second, time.Millisecond)
	for _, next := range []uplinkRoute{{index: 4, mtu: 1280}, {}, {index: 4, mtu: 1280}} {
		before := a.Paths()[0].LastProbeSuccess
		route = next
		refresh()
		if route.index == 0 {
			continue
		}
		require.Eventually(t, func() bool {
			path, ok := a.PreferredPath(b.ID())
			return ok && path.LastProbeSuccess.After(before) && path.StreamRecoveredAt.IsZero()
		}, time.Second, time.Millisecond)
	}
}

func TestUplinkChangesRefreshAdvertisement(t *testing.T) {
	ctx := t.Context()
	p := testProfile(t, "transport: {listen: {automatic: true}}")
	var ip atomic.Value
	ip.Store(netip.Addr{})
	changes := make(chan struct{}, 8)
	svc, err := Start(ctx, "", Options{
		Profile:       func() *Profile { return p },
		UplinkIPv6:    func() netip.Addr { return ip.Load().(netip.Addr) },
		UplinkChanges: changes,
	})
	require.NoError(t, err)
	defer func() { require.NoError(t, svc.Close()) }()
	initial, err := svc.Status(ctx)
	require.NoError(t, err)
	i := slices.IndexFunc(initial.Listeners, func(ep waysplice.Endpoint) bool { return ep.Address.Addr().Is6() })
	if i < 0 {
		t.Skip("no UDP6 listener")
	}
	port := initial.Listeners[i].Address.Port()
	require.NotZero(t, port)
	require.Empty(t, initial.Advertised)
	for _, next := range []netip.Addr{netip.MustParseAddr("2001:db8:1::2"), netip.MustParseAddr("2001:db8:2::2"), {}, netip.MustParseAddr("2001:db8:1::2")} {
		ip.Store(next)
		for range 3 {
			changes <- struct{}{}
		}
		var want []waysplice.Endpoint
		if next.IsValid() {
			want = []waysplice.Endpoint{{Network: "udp", Address: netip.AddrPortFrom(next, port)}}
		}
		require.Eventually(t, func() bool {
			st, err := svc.Status(ctx)
			return err == nil && st.Node.Instance == initial.Node.Instance && slices.Equal(st.Listeners, initial.Listeners) && slices.Equal(st.Advertised, want)
		}, 3*time.Second, 10*time.Millisecond)
	}
}

func TestMissingAutomaticListenerRecovery(t *testing.T) {
	ctx := t.Context()
	pc, err := net.ListenPacket("udp6", "[::]:0")
	if err != nil {
		t.Skip("UDP6 unavailable")
	}
	require.NoError(t, pc.Close())
	var available atomic.Bool
	var attempts atomic.Int32
	changes := make(chan struct{}, 1)
	p := testProfile(t, "transport: {listen: {automatic: true}}")
	opts := Options{
		Profile: func() *Profile { return p }, UplinkChanges: changes,
		SocketControl: func(network, _ string, _ syscall.RawConn) error {
			if network == "udp6" && !available.Load() {
				attempts.Add(1)
				return syscall.EAFNOSUPPORT
			}
			return nil
		},
	}
	svc, err := Start(ctx, "", opts)
	require.NoError(t, err)
	defer func() { require.ErrorIs(t, svc.Close(), ErrInterfaceUnavailable) }()
	initial, err := svc.Status(ctx)
	require.NoError(t, err)
	require.Len(t, initial.Listeners, 1)
	require.True(t, initial.Listeners[0].Address.Addr().Is4())
	changes <- struct{}{}
	require.Eventually(t, func() bool { return attempts.Load() >= 2 }, 2*time.Second, time.Millisecond)
	_, err = svc.Status(ctx)
	require.NoError(t, err)
	available.Store(true)
	changes <- struct{}{}
	select {
	case <-svc.Done():
		require.ErrorIs(t, svc.Wait(), ErrInterfaceUnavailable)
	case <-time.After(2 * time.Second):
		t.Fatal("automatic listener did not request a restart")
	}
	next, err := Start(ctx, "", opts)
	require.NoError(t, err)
	defer func() { require.NoError(t, next.Close()) }()
	restored, err := next.Status(ctx)
	require.NoError(t, err)
	require.Len(t, restored.Listeners, 2)
}
