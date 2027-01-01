package waysplice

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"gopkg.d7z.net/waysplice/internal/cms"
	"gopkg.d7z.net/waysplice/internal/protocol"
	"gopkg.d7z.net/waysplice/pki"
	"gopkg.d7z.net/waysplice/yamux"

	"github.com/stretchr/testify/require"
)

func TestSessionReceiveLimit(t *testing.T) {
	for _, kind := range []string{"tcp", "udp", "relay"} {
		t.Run(kind, func(t *testing.T) {
			var f *fixture
			if kind == "relay" {
				f = newFixture(t, "tcp", "both", "udp")
				f.link(0, 1)
				f.link(1, 2)
				f.cfg.Members[1].Transit = true
				f.cfg.Members[0].Restricted = true
			} else {
				f = newFixture(t, kind, kind)
			}
			last := len(f.opts) - 1
			f.opts[0].MaxIPSize, f.opts[last].MaxIPSize = 1500, 1280
			f.start()
			a, b := f.nodes[0], f.nodes[last]
			received := make(chan []byte, 2)
			_, err := b.OpenIPPort(IPPortOptions{Deliver: func(_ PeerID, p []byte) { received <- p }})
			require.NoError(t, err)
			results := make(chan TransmitResult, 2)
			out, err := a.OpenIPPort(IPPortOptions{Deliver: func(PeerID, []byte) {}, ObserveTransmit: func(r TransmitResult) { results <- r }})
			require.NoError(t, err)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			require.NoError(t, a.ConnectPeer(ctx, b.Addresses().IPv4))
			require.Equal(t, 1280, a.RecommendedMTU(b.id, true, 1500))
			require.True(t, slices.ContainsFunc(a.Paths(), func(s PathStatus) bool { return s.Peer == b.id && s.Transport == kind && s.RemoteIPLimit == 1280 }))
			small := testIPv6(a.Addresses().IPv6, b.Addresses().IPv6, 1280)
			require.NoError(t, out.WriteIP(b.id, testIPv6(a.Addresses().IPv6, b.Addresses().IPv6, 1500)))
			require.NoError(t, out.WriteIP(b.id, small))
			select {
			case p := <-received:
				require.Equal(t, small, p)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			require.Eventually(t, func() bool { return len(results) == 2 }, time.Second, time.Millisecond)
			oversized := <-results
			require.ErrorIs(t, oversized.Err, ErrPacketTooLarge)
			require.Equal(t, kind, oversized.Transport)
			require.NoError(t, (<-results).Err)
			require.EqualValues(t, 1, out.Stats().RejectedOutbound)
		})
	}
}

func TestRelaySearchSkipsUnreachableTargets(t *testing.T) {
	f := newFixture(t, "", "", "", "")
	f.link(0, 1)
	f.link(2, 3)
	f.cfg.Members[1].Transit = true
	f.cfg.Members[2].Transit = true
	f.start()
	a := f.nodes[0]
	// Neither a member outside the view nor a disconnected component can
	// yield a relay route. Both identities remain eligible for direct discovery.
	unknown := labPeer(netip.MustParseAddr("10.13.0.20"))
	for _, peer := range []PeerID{unknown, f.nodes[3].ID()} {
		require.ErrorIs(t, a.ConnectPeerID(t.Context(), peer), ErrPeerUnavailable)
		a.mu.Lock()
		_, retained := a.routeCursors[peer]
		a.mu.Unlock()
		require.False(t, retained)
	}
}

func TestRelaySearchContinuesAcrossDials(t *testing.T) {
	f := newFixture(t, slices.Repeat([]string{"tcp"}, maxCircuitAttempts+4)...)
	last := len(f.opts) - 1
	f.link(0, 1)
	for i := 2; i < last; i++ {
		f.link(1, i)
		f.link(i, last)
	}
	for i := range f.opts {
		f.opts[i].MaintenanceInterval = time.Hour
		f.cfg.Members[i].Restricted = true
		f.cfg.Members[i].Transit = i > 0 && i < last
	}
	f.start()
	a, r, via, b := f.nodes[0], f.nodes[1], f.nodes[last-1], f.nodes[last]
	configured, effective := a.PeerPathPolicy(b.id)
	require.Equal(t, Auto, configured)
	require.Equal(t, RelayOnly, effective)
	for i := 2; i < last-1; i++ {
		require.NoError(t, r.SetPeerPathPolicy(f.nodes[i].id, Blocked))
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	// The only usable circuit must be ready but just beyond the first search budget.
	for _, leg := range [][2]*Node{{a, r}, {r, via}, {via, b}} {
		from, to := leg[0], leg[1]
		require.NoError(t, from.ConnectPeerID(ctx, to.id))
		require.Eventually(t, func() bool {
			return from.preferredSession(to.id, true) != nil && to.preferredSession(from.id, true) != nil
		}, time.Second, time.Millisecond)
	}
	require.ErrorIs(t, a.ConnectPeer(ctx, b.Addresses().IPv4), ErrPeerUnavailable)
	require.NoError(t, a.ConnectPeer(ctx, b.Addresses().IPv4))
	want := []PeerID{a.id, r.id, via.id, b.id}
	require.True(t, slices.ContainsFunc(a.Paths(), func(s PathStatus) bool { return s.Peer == b.id && slices.Equal(s.Circuit, want) }))
}

func TestRelaySearchAfterLastCandidate(t *testing.T) {
	f := newFixture(t, "tcp", "tcp", "tcp")
	f.link(0, 1)
	f.link(1, 2)
	f.cfg.Members[1].Transit = true
	for i := range f.opts {
		f.opts[i].Transport.ALPN = []string{"lab-mesh", "next"}
		if i != 0 {
			slices.Reverse(f.opts[i].Transport.ALPN)
		}
		f.opts[i].MaintenanceInterval = time.Hour
	}
	// The only transit node initially declines the canary's one candidate.
	view := f.cfg
	view.Members = slices.Clone(view.Members)
	view.Members[1].Transit = false
	f.opts[1].Topology = view
	f.start()
	a, relay, b := f.nodes[0], f.nodes[1], f.nodes[2]
	require.NoError(t, a.SetPeerPathPolicy(b.id, RelayOnly))
	require.Error(t, a.dialRelay(t.Context(), b.id, 1))
	require.NoError(t, relay.ApplyTopology(t.Context(), f.cfg))
	require.NoError(t, a.ConnectPeerID(t.Context(), b.id))
	path, ok := a.PreferredPath(b.id)
	require.True(t, ok)
	require.Equal(t, []PeerID{a.id, relay.id, b.id}, path.Circuit)
	require.Equal(t, f.opts[0].Transport.ALPN[0], path.ALPN)
}

func TestIntroductionLookupAndAuthorization(t *testing.T) {
	f := newFixture(t, "tcp", "tcp", "tcp", "tcp", "tcp", "tcp")
	until := time.Now().Add(20 * time.Second)
	var cutoff atomic.Int64
	cutoff.Store(until.UnixNano())
	f.opts[0].Auth.CheckChain = func(_ context.Context, c ChainCheck) (time.Time, error) {
		if c.Usage == x509.ExtKeyUsageCodeSigning && !c.Local {
			return time.Unix(0, cutoff.Load()), nil
		}
		return time.Time{}, nil
	}
	for i := range f.opts {
		f.opts[i].MaintenanceInterval = time.Hour
	}
	f.start()
	hub := f.nodes[0]
	for _, n := range f.nodes[1:] {
		require.NoError(t, hub.ConnectPeer(t.Context(), n.Addresses().IPv4))
	}
	for _, peer := range f.nodes[1:] {
		require.True(t, hub.rendezvous(t.Context(), peer.id).answered)
		hub.mu.Lock()
		learned := hub.introductions.byPeer[peer.id]
		hub.mu.Unlock()
		require.True(t, learned.authorizedUntil.Equal(until))
		require.True(t, learned.Expires.After(until))
		ack := hub.newHello(&session{peer: peer.id, instance: peer.instance})
		require.Equal(t, learned.Revision, ack.SeenRevision)
	}
	peer := f.nodes[1]
	ep := f.cfg.Members[1].Endpoints[0]
	addresses := peer.Addresses()
	shorter := time.Now().Add(10 * time.Second)
	cutoff.Store(shorter.UnixNano())
	require.NoError(t, hub.Revalidate(t.Context()))
	hub.mu.Lock()
	deadline := hub.introductions.byEndpoint[ep][peer.id]
	owner := hub.introductions.byAddress[addresses.IPv6]
	hub.mu.Unlock()
	require.True(t, deadline.Equal(shorter))
	require.Equal(t, peer.id, owner)
	cutoff.Store(time.Now().Add(150 * time.Millisecond).UnixNano())
	require.True(t, cacheSignedIntroduction(t, hub, cms.Object{DER: peer.localIntroduction(peer.policy.Load()).record}))
	require.Eventually(t, func() bool {
		hub.prunePaths()
		hub.mu.Lock()
		defer hub.mu.Unlock()
		_, known := hub.introductions.byPeer[peer.id]
		_, indexed := hub.introductions.byEndpoint[ep][peer.id]
		_, v4 := hub.introductions.byAddress[addresses.IPv4]
		_, v6 := hub.introductions.byAddress[addresses.IPv6]
		return !known && !indexed && !v4 && !v6
	}, time.Second, 10*time.Millisecond)
}

func TestCanaryAndTransmitHysteresis(t *testing.T) {
	f := newFixture(t, "tcp", "tcp")
	backup, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { backup.Close() })
	vip := netip.MustParseAddr("10.13.0.200")
	f.cfg.Members[1].AnycastIPs = []netip.Addr{vip}
	ep := Endpoint{"tcp", addrPort(backup.Addr())}
	f.cfg.Members[1].Endpoints = append(f.cfg.Members[1].Endpoints, ep)
	for i := range f.opts {
		f.opts[i].MaintenanceInterval = time.Hour
	}
	f.start()
	a, b := f.nodes[0], f.nodes[1]
	require.NoError(t, a.ConnectPeer(t.Context(), b.Addresses().IPv4))
	reissued := f.issue(b.Addresses().IPv4, pki.Scope{AnycastIPs: []netip.Addr{vip}})
	waitForSession(t, b, a.id)
	require.NoError(t, b.ReloadCertificates(t.Context(), reissued))
	// A second physical listener forwards authenticated connections to the same node.
	go func() {
		for range 2 {
			c, err := backup.Accept()
			if err != nil {
				return
			}
			_, _ = b.attachTLS(b.ctx, c, PeerID{}, nil, false, nil, netip.AddrPort{})
		}
	}()
	primary := a.preferredSession(b.id, false)
	a.probeAlternatePaths(t.Context(), b.id)
	a.mu.Lock()
	sessions := slices.Clone(a.peers[b.id].sessions)
	a.mu.Unlock()
	require.Len(t, sessions, 2)
	require.Equal(t, ep.Address, sessions[1].endpoint)

	sent := make(chan TransmitResult, 1)
	port, err := a.OpenIPPort(IPPortOptions{Deliver: func(PeerID, []byte) {}, ObserveTransmit: func(r TransmitResult) { sent <- r }})
	require.NoError(t, err)
	setRTTs := func(primary, backup time.Duration) {
		a.mu.Lock()
		defer a.mu.Unlock()
		for i, rtt := range []time.Duration{primary, backup} {
			s := sessions[i]
			s.rtt = rtt * time.Millisecond
			s.jitter = 0
		}
	}
	send := func(dst netip.Addr) netip.AddrPort {
		t.Helper()
		require.NoError(t, port.WriteIP(b.id, testIPv4(a.Addresses().IPv4, dst, "data")))
		select {
		case r := <-sent:
			require.NoError(t, r.Err)
			return r.Endpoint
		case <-time.After(time.Second):
			t.Fatal("no transmit result")
			return netip.AddrPort{}
		}
	}
	round := func() {
		a.mu.Lock()
		defer a.mu.Unlock()
		paths := a.peers[b.id]
		now := time.Now()
		for _, path := range sessions {
			path.updateProbeStatsLocked(now, path.rtt, 0, 0, true)
			a.reviewPathQualityLocked(paths, path, now)
		}
	}
	setRTTs(10, 11)
	require.Equal(t, primary.endpoint, send(b.Addresses().IPv4))
	require.Equal(t, ep.Address, send(vip))

	// A grant specific to the VIP must not displace unrelated flows.
	setRTTs(100, 10)
	for range 3 {
		round()
	}
	require.Equal(t, primary.endpoint, send(b.Addresses().IPv4))
	primary.close()
	require.Equal(t, ep.Address, send(b.Addresses().IPv4))
	primary, err = a.dialEndpoint(t.Context(), b.id, f.cfg.Members[1].Endpoints[0], true)
	require.NoError(t, err)
	sessions[0] = primary
	a.mu.Lock()
	a.peers[b.id].lastSwitch = time.Now().Add(-pathHoldDown)
	a.mu.Unlock()
	setRTTs(10, 100)
	for range 2 {
		round()
	}
	require.NoError(t, a.ConnectPeer(t.Context(), b.Addresses().IPv4))
	status := a.Paths()
	require.Len(t, status, 2)
	require.True(t, status[0].Active)
	require.Equal(t, ep.Address, status[0].Endpoint)
	path, ok := a.PreferredPath(b.id)
	require.True(t, ok)
	require.Equal(t, status[0], path)
	require.Equal(t, ep.Address, send(b.Addresses().IPv4))
	round()
	require.Equal(t, primary.endpoint, send(b.Addresses().IPv4))
	setRTTs(100, 10)
	for range 3 {
		round()
	}
	require.Equal(t, primary.endpoint, send(b.Addresses().IPv4))
	require.False(t, a.EndpointDialNeeded(b.id, Endpoint{"tcp", netip.MustParseAddrPort("192.0.2.1:443")}))
	sessions[1].close()
	require.True(t, a.EndpointDialNeeded(b.id, ep))
	require.False(t, a.EndpointDialNeeded(b.id, f.cfg.Members[1].Endpoints[0]))
	id, err := a.ConnectEndpoint(t.Context(), ep)
	require.NoError(t, err)
	require.Equal(t, b.id, id)
	require.False(t, a.EndpointDialNeeded(id, ep))
}

func TestInboundTCPCanaryAndExplicitDial(t *testing.T) {
	f := newFixture(t, "both", "both")
	for i := range f.opts {
		f.opts[i].MaintenanceInterval = time.Hour
	}
	f.start()
	a, b := f.nodes[0], f.nodes[1]
	for _, ep := range f.cfg.Members[1].Endpoints {
		_, err := a.ConnectEndpoint(t.Context(), ep)
		require.NoError(t, err)
	}
	require.Eventually(t, func() bool { return len(b.Paths()) == 2 }, time.Second, time.Millisecond)
	require.Equal(t, "udp", b.preferredSession(a.id, true).kind)
	b.probeAlternatePaths(t.Context(), a.id)
	require.Len(t, b.Paths(), 2)
	id, err := b.ConnectEndpoint(t.Context(), f.cfg.Members[0].Endpoints[1])
	require.NoError(t, err)
	require.Equal(t, a.id, id)
	require.Len(t, b.Paths(), 3)
}

func TestDegradedInboundTCPRedialsListener(t *testing.T) {
	f := newFixture(t, "tcp", "tcp")
	f.start()
	a, b := f.nodes[0], f.nodes[1]
	require.NoError(t, a.ConnectPeerID(t.Context(), b.id))
	require.Eventually(t, func() bool { return b.preferredSession(a.id, true) != nil }, time.Second, time.Millisecond)
	inbound := b.preferredSession(a.id, true)
	require.False(t, inbound.outgoing)
	require.True(t, b.recoverIPWrite(inbound))
	require.Eventually(t, func() bool {
		path, ok := b.PreferredPath(a.id)
		return ok && path.Endpoint == f.cfg.Members[0].Endpoints[0].Address && path.SwitchReason == "write failure"
	}, 2*time.Second, time.Millisecond)
}

func advanceProbes(d time.Duration) {
	time.Sleep(d)
	synctest.Wait()
}

func TestControlOpenDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		local, remote := net.Pipe()
		defer remote.Close()
		cfg := yamux.DefaultConfig()
		cfg.EnableKeepAlive = false
		cfg.AcceptBacklog = 1
		mux, err := yamux.Client(local, cfg)
		require.NoError(t, err)
		defer mux.Close()
		go func() { _, _ = io.Copy(io.Discard, remote) }()
		s := &session{n: &Node{o: Options{DialTimeout: DefaultDialTimeout}}, mux: mux}
		_, err = s.open(t.Context())
		require.NoError(t, err)

		for _, timeout := range []time.Duration{time.Second, time.Minute} {
			ctx, cancel := context.WithTimeout(t.Context(), timeout)
			start := time.Now()
			_, err := s.ping(ctx)
			cancel()
			require.ErrorIs(t, err, context.DeadlineExceeded)
			require.Equal(t, min(timeout, DefaultDialTimeout), time.Since(start))
		}
		require.Equal(t, 1, mux.NumStreams())
	})
}

func TestChaosRelayLegExhaustion(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t, "", "", "")
		f.cfg.Automatic = true
		f.cfg.Members[1].Transit = true
		f.start()
		a, relay, b := f.nodes[0], f.nodes[1], f.nodes[2]
		connectPipe(t, a, relay)
		connectPipe(t, relay, b)
		require.NoError(t, a.ConnectPeerID(t.Context(), b.id))
		synctest.Wait()
		circuit := a.preferredSession(b.id, false)
		leg := circuit.lease.legs[0]
		connectPipe(t, relay, a)
		synctest.Wait()
		require.Same(t, leg, a.preferredSession(relay.id, true))

		var wg sync.WaitGroup
		for range maxSessionStreams {
			wg.Go(leg.markStreamsExhausted)
		}
		wg.Wait()
		synctest.Wait()
		require.Equal(t, 1, leg.failures)
		_, err := leg.open(t.Context())
		require.ErrorIs(t, err, yamux.ErrStreamsExhausted)
		backup := a.preferredSession(relay.id, true)
		require.NotSame(t, leg, backup)
		require.True(t, a.pingSession(backup, time.Second))
		require.True(t, a.pingSession(circuit, time.Second))
		require.Equal(t, 1, relay.RelayStatus().TransitCircuits)
		advanceProbes(2 * a.o.Probe.Interval)
		require.True(t, leg.closed.Load())
		require.Same(t, backup, a.preferredSession(relay.id, true))
	})
}

func TestPingTimeout(t *testing.T) {
	s := &session{}
	require.Equal(t, DefaultDialTimeout, s.pingTimeout(DefaultDialTimeout, false))
	s.rtt = 20 * time.Millisecond
	require.Equal(t, time.Second, s.pingTimeout(DefaultDialTimeout, false))
	require.Equal(t, 500*time.Millisecond, s.pingTimeout(500*time.Millisecond, false))
	s.rtt, s.jitter = 340*time.Millisecond, 110*time.Millisecond
	require.Equal(t, 1800*time.Millisecond, s.pingTimeout(DefaultDialTimeout, false))
	require.Equal(t, DefaultDialTimeout, s.pingTimeout(DefaultDialTimeout, true))
	s.failures = 1
	require.Equal(t, DefaultDialTimeout, s.pingTimeout(DefaultDialTimeout, false))
}

func TestIdlePathMaintenance(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t, "", "")
		f.opts[0].MaintenanceInterval = 0
		f.opts[1].Probe.Interval = 3 * time.Second
		f.cfg.Members[1].Endpoints = []Endpoint{{"tcp", netip.MustParseAddrPort("192.0.2.1:4242")}}
		f.opts[0].Transport.DialTCP = func(context.Context, string, string) (net.Conn, error) {
			return nil, net.ErrClosed
		}
		f.start()
		a, b := f.nodes[0], f.nodes[1]
		connectPipe(t, a, b)
		synctest.Wait()
		out := a.preferredSession(b.id, true)
		require.Zero(t, a.Paths()[0].LastProbeSuccess)

		// A missing acknowledgement should not resend the signed record on every ping.
		a.mu.Lock()
		out.ackedRevision = 0
		a.mu.Unlock()
		advanceProbes(4 * time.Second)
		require.Equal(t, time.Now(), a.Paths()[0].LastProbeSuccess)
		require.NotEmpty(t, a.newHello(out).Record)
		advanceProbes(2 * time.Second)
		require.Empty(t, a.newHello(out).Record)

		advanceProbes(62 * time.Second)
		last := a.Paths()[0].LastProbeSuccess
		failures := a.ControlStatus().DialFailures
		require.Positive(t, failures)
		advanceProbes(7 * time.Second)
		require.Equal(t, last, a.Paths()[0].LastProbeSuccess)
		fixed := b.Paths()[0].LastProbeSuccess
		advanceProbes(3 * time.Second)
		require.Equal(t, 3*time.Second, b.Paths()[0].LastProbeSuccess.Sub(fixed))
		require.Equal(t, 10*time.Second, a.Paths()[0].LastProbeSuccess.Sub(last))
		require.Equal(t, failures, a.ControlStatus().DialFailures)

		// Inbound IP traffic resumes both probing and backup discovery.
		_, err := a.OpenIPPort(IPPortOptions{Deliver: func(PeerID, []byte) {}})
		require.NoError(t, err)
		port, err := b.OpenIPPort(IPPortOptions{Deliver: func(PeerID, []byte) {}})
		require.NoError(t, err)
		advanceProbes(3*time.Second + time.Millisecond)
		fixed = b.Paths()[0].LastProbeSuccess
		require.NoError(t, port.WriteIP(a.id, testIPv4(f.ips[1], f.ips[0], "resume")))
		synctest.Wait()
		require.Equal(t, fixed, b.Paths()[0].LastProbeSuccess)
		require.Equal(t, time.Now(), a.Paths()[0].LastProbeSuccess)
		require.Greater(t, a.ControlStatus().DialFailures, failures)
	})
}

func TestChaosIdleIntroductionChanges(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t, "", "")
		f.opts[0].MaintenanceInterval = 0
		f.opts[1].Probe.Interval = 2 * time.Minute
		route := netip.MustParsePrefix("172.30.0.0/24")
		f.cfg.Members[1].RoutedPrefixes = []netip.Prefix{route}
		var rejectGrant atomic.Bool
		f.opts[0].Auth.CheckChain = func(_ context.Context, check ChainCheck) (time.Time, error) {
			if !check.Local && check.Purpose == ClusterGrant && rejectGrant.Load() {
				return time.Time{}, ErrPathPolicy
			}
			return time.Time{}, nil
		}
		dials := make(chan string, 1)
		f.opts[0].Transport.DialTCP = func(_ context.Context, _, addr string) (net.Conn, error) {
			dials <- addr
			return nil, net.ErrClosed
		}
		f.start()
		a, b := f.nodes[0], f.nodes[1]
		// A long ping interval must still refresh the record before expiry.
		first := b.localIntroduction(b.policy.Load())
		time.Sleep(10 * time.Second)
		connectPipe(t, a, b)
		advanceProbes(42 * time.Second)
		matches := a.ipMatches(f.ips[1], nil)
		require.Len(t, matches, 1)
		require.True(t, matches[0].ValidUntil.After(first.Expires))
		path, ok := b.PreferredPath(a.id)
		require.True(t, ok)
		require.Zero(t, path.LastProbeSuccess)

		advanceProbes(30 * time.Second)
		target := route.Addr().Next()
		require.Empty(t, a.ipMatches(target, nil))

		// The first Hello after rotation can only acknowledge the old grant.
		rejectGrant.Store(true)
		next := f.issue(f.ips[1], pki.Scope{RoutedPrefixes: []netip.Prefix{route}})
		require.NoError(t, b.ReloadCertificates(t.Context(), next))
		advanceProbes(4 * time.Second)
		require.Empty(t, a.ipMatches(target, nil))
		rejectGrant.Store(false)
		advanceProbes(5 * time.Second)
		matches = a.ipMatches(target, nil)
		require.Len(t, matches, 1)
		require.Equal(t, route, matches[0].Prefix)

		// Withdraw the route and publish a new listener while the IP port is idle.
		ep := Endpoint{"tcp", netip.MustParseAddrPort("192.0.2.1:8443")}
		f.cfg.Members[1].RoutedPrefixes = nil
		f.cfg.Members[1].Endpoints = []Endpoint{ep}
		require.NoError(t, b.ApplyTopology(t.Context(), f.cfg))
		advanceProbes(7 * time.Second)
		require.Empty(t, a.ipMatches(target, nil))
		require.Len(t, dials, 1)
		require.Equal(t, ep.Address.String(), <-dials)
	})
}

func TestMaintenanceProbesWholeHub(t *testing.T) {
	const interval = 500 * time.Millisecond
	f := newFixture(t, slices.Repeat([]string{"tcp"}, 17)...)
	for i := range f.opts {
		f.opts[i].MaintenanceInterval = time.Hour
	}
	f.opts[0].Probe.Interval = interval
	f.start()
	hub := f.nodes[0]
	for _, peer := range f.nodes[1:] {
		_, err := peer.ConnectEndpoint(t.Context(), f.cfg.Members[0].Endpoints[0])
		require.NoError(t, err)
	}
	since := time.Now()
	require.Eventually(t, func() bool {
		paths := hub.Paths()
		for i := range paths {
			last := paths[i].LastProbeSuccess
			if !last.After(since) || time.Since(last) >= 2*interval {
				return false
			}
		}
		return len(paths) == len(f.nodes)-1
	}, 5*time.Second, 10*time.Millisecond)
}

func TestMaintenanceReachesLaterNeighbors(t *testing.T) {
	f := newFixture(t, slices.Repeat([]string{"tcp"}, 19)...)
	last := len(f.opts) - 1
	first, late := f.opts[1].Transport.TCP4.Addr().String(), f.opts[last].Transport.TCP4.Addr().String()
	f.opts[0].Transport.DialTCP = func(ctx context.Context, network, address string) (net.Conn, error) {
		if address == first || address == late {
			return (&net.Dialer{}).DialContext(ctx, network, address)
		}
		<-ctx.Done()
		return nil, ctx.Err()
	}
	var live []*Node
	for _, i := range []int{0, 1, last} {
		o := f.opts[i]
		o.Topology = f.cfg
		o.MaintenanceInterval = 25 * time.Millisecond
		o.DialTimeout = 150 * time.Millisecond
		n, err := New(t.Context(), o)
		require.NoError(t, err)
		t.Cleanup(func() { n.Close() })
		require.NoError(t, n.Start())
		live = append(live, n)
	}
	a := live[0]
	require.NoError(t, a.ConnectPeer(t.Context(), live[1].Addresses().IPv4))
	for i := 1; i <= last; i++ {
		f.link(0, i)
	}
	require.NoError(t, a.ApplyTopology(t.Context(), f.cfg))
	require.Eventually(t, func() bool {
		var healthy, joined bool
		for _, p := range a.Paths() {
			healthy = healthy || p.Peer == live[1].id && p.RTT > 0
			joined = joined || p.Peer == live[2].id && p.RTT > 0
		}
		return healthy && joined
	}, 4*time.Second, 10*time.Millisecond)
}

func TestNeighborReconnect(t *testing.T) {
	f := newFixture(t, "", "tcp")
	f.link(0, 1)
	for i := range f.opts {
		f.opts[i].MaintenanceInterval = 40 * time.Millisecond
		f.opts[i].Probe.Interval = 2 * time.Minute
	}
	var offline atomic.Bool
	f.opts[0].Transport.DialTCP = func(ctx context.Context, network, address string) (net.Conn, error) {
		if offline.Load() {
			return nil, errors.New("link down")
		}
		return (&net.Dialer{}).DialContext(ctx, network, address)
	}
	f.start()
	a, b := f.nodes[0], f.nodes[1]
	require.Eventually(t, func() bool { return a.preferredSession(b.id, true) != nil }, 2*time.Second, 5*time.Millisecond)
	offline.Store(true)
	failures := a.ControlStatus().DialFailures
	a.preferredSession(b.id, true).close()
	require.Eventually(t, func() bool {
		return len(a.Paths()) == 0 && a.ControlStatus().DialFailures > failures
	}, 2*time.Second, 5*time.Millisecond)
	offline.Store(false)
	require.Eventually(t, func() bool { return len(a.Paths()) == 1 }, 2*time.Second, 5*time.Millisecond)
}

func TestProbeFailureThresholdAfterRecovery(t *testing.T) {
	f := newFixture(t, "udp", "udp")
	for i := range f.opts {
		f.opts[i].MaintenanceInterval = time.Hour
	}
	f.opts[0].Probe = ProbeOptions{Interval: 400 * time.Millisecond, FailureThreshold: 2}
	f.opts[0].DialTimeout = 250 * time.Millisecond
	f.start()
	a, b := f.nodes[0], f.nodes[1]
	require.NoError(t, a.ConnectPeerID(t.Context(), b.id))
	s := a.preferredSession(b.id, true)
	require.NotNil(t, s)
	checkFailures := func(count int) {
		t.Helper()
		require.Eventually(t, func() bool {
			p, ok := a.PreferredPath(b.id)
			return ok && p.Failures == count
		}, 4*time.Second, 5*time.Millisecond)
	}
	f.sockets[0].drop.Store(true)
	checkFailures(1)
	f.sockets[0].drop.Store(false)
	checkFailures(0)
	f.sockets[0].drop.Store(true)
	checkFailures(1)
	require.Eventually(t, func() bool { return len(a.Paths()) == 0 }, 4*time.Second, 5*time.Millisecond)
	a.mu.Lock()
	failures := s.failures
	a.mu.Unlock()
	require.Equal(t, 2, failures)
}

type interruptedListener struct {
	net.Listener
	calls int
	stop  chan struct{}
	fatal error
}

func (l *interruptedListener) Accept() (net.Conn, error) {
	l.calls++
	switch l.calls {
	case 1:
		return nil, &net.OpError{Op: "accept", Net: "tcp", Err: os.ErrDeadlineExceeded}
	case 2:
		return l.Listener.Accept()
	default:
		<-l.stop
		return nil, l.fatal
	}
}

func TestTCPListenerRecoveryAndFailure(t *testing.T) {
	for _, kind := range []string{"dedicated", "shared"} {
		t.Run(kind, func(t *testing.T) {
			f := newFixture(t, "tcp", "tcp")
			l := &interruptedListener{Listener: f.opts[1].Transport.TCP4, stop: make(chan struct{}), fatal: errors.New("listener unavailable")}
			stop := sync.OnceFunc(func() { close(l.stop) })
			defer stop()
			f.opts[1].Transport.TCP4 = l
			var other net.Listener
			if kind == "shared" {
				other = f.shareTCP(1).Other()
			}
			f.start()
			a, b := f.nodes[0], f.nodes[1]
			require.NoError(t, a.ConnectPeer(t.Context(), b.Addresses().IPv4))
			stop()
			require.Eventually(t, func() bool { return b.ControlStatus().ListenerErrors["tcp4"] == l.fatal.Error() }, time.Second, time.Millisecond)
			require.True(t, b.ControlStatus().Ready)
			if other != nil {
				_, err := other.Accept()
				require.ErrorIs(t, err, l.fatal)
			}
		})
	}
}

func TestCloseDuringReceiveLimitExchange(t *testing.T) {
	f := newFixture(t, "tcp", "tcp")
	f.opts[1].DialTimeout = time.Minute
	f.start()
	a, b := f.nodes[0], f.nodes[1]
	d := tls.Dialer{Config: a.tlsConfig(b.id, true, a.cred.Load())}
	c, err := d.DialContext(t.Context(), "tcp", f.opts[1].Transport.TCP4.Addr().String())
	require.NoError(t, err)
	defer c.Close()
	// Send only the first byte of the two-byte client preface.
	_, err = c.Write([]byte{5})
	require.NoError(t, err)
	done := make(chan error, 1)
	go func() { done <- b.Close() }()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(time.Second):
		t.Fatal("closing node waited for the receive limit deadline")
	}
}

func TestColdCircuitAcrossSlowHops(t *testing.T) {
	f := newFixture(t, "udp", "both", "tcp", "tcp")
	for i := 0; i < 3; i++ {
		f.link(i, i+1)
	}
	f.cfg.Members[1].Transit = true
	f.cfg.Members[2].Transit = true
	for i, opts := range f.opts {
		opts.Topology = f.cfg
		opts.MaintenanceInterval = time.Hour
		opts.DialTimeout = 600 * time.Millisecond
		if i == 1 || i == 2 {
			opts.Transport.DialTCP = func(ctx context.Context, network, address string) (net.Conn, error) {
				select {
				case <-time.After(375 * time.Millisecond):
				case <-ctx.Done():
					return nil, ctx.Err()
				}
				return (&net.Dialer{}).DialContext(ctx, network, address)
			}
		}
		n, err := New(t.Context(), opts)
		require.NoError(t, err)
		// Keep the two downstream legs cold until the foreground circuit reaches them.
		for range cap(n.neighborDialSlots) {
			n.neighborDialSlots <- struct{}{}
		}
		t.Cleanup(func() { n.Close() })
		require.NoError(t, n.Start())
		f.nodes = append(f.nodes, n)
	}
	a, b := f.nodes[0], f.nodes[3]
	_, err := a.ConnectEndpoint(t.Context(), f.cfg.Members[1].Endpoints[0])
	require.NoError(t, err)
	require.NoError(t, a.SetPeerPathPolicy(b.id, RelayOnly))
	require.NoError(t, a.ConnectPeerID(t.Context(), b.id))
	path, ok := a.PreferredPath(b.id)
	require.True(t, ok)
	require.Equal(t, []PeerID{a.id, f.nodes[1].id, f.nodes[2].id, b.id}, path.Circuit)
	received := make(chan []byte, 1)
	_, err = b.OpenIPPort(IPPortOptions{Deliver: func(_ PeerID, data []byte) { received <- data }})
	require.NoError(t, err)
	out, err := a.OpenIPPort(IPPortOptions{Deliver: func(PeerID, []byte) {}})
	require.NoError(t, err)
	packet := testIPv4(a.Addresses().IPv4, b.Addresses().IPv4, "first circuit")
	require.NoError(t, out.WriteIP(b.id, packet))
	select {
	case data := <-received:
		require.Equal(t, packet, data)
	case <-time.After(2 * time.Second):
		t.Fatal("first circuit did not deliver the packet")
	}
}

type failingUDPReader struct {
	net.PacketConn
	err error
}

func (s failingUDPReader) ReadFrom(b []byte) (int, net.Addr, error) {
	n, from, err := s.PacketConn.ReadFrom(b)
	if err == nil {
		return 0, nil, s.err
	}
	return n, from, err
}

func TestUDPListenerFailure(t *testing.T) {
	for _, kind := range []string{"dedicated", "shared"} {
		t.Run(kind, func(t *testing.T) {
			f := newFixture(t, "udp")
			socket := failingUDPReader{f.opts[0].Transport.UDP4, errors.New("physical UDP reader failed")}
			f.opts[0].Transport.UDP4 = socket
			var other net.PacketConn
			if kind == "shared" {
				other = f.shareUDP(0).Other()
			}
			f.start()
			n := f.nodes[0]
			_, err := socket.WriteTo([]byte{1}, socket.LocalAddr())
			require.NoError(t, err)
			require.Eventually(t, func() bool { return n.ControlStatus().ListenerErrors["udp4"] != "" }, time.Second, time.Millisecond)
			require.Contains(t, n.ControlStatus().ListenerErrors["udp4"], socket.err.Error())
			if other != nil {
				_, _, err := other.ReadFrom(make([]byte, 1))
				require.ErrorIs(t, err, socket.err)
			}
			require.True(t, n.ControlStatus().Ready)
		})
	}
	f := newFixture(t, "udp")
	f.start()
	require.NoError(t, f.nodes[0].Close())
	require.Empty(t, f.nodes[0].ControlStatus().ListenerErrors)
}

func TestSessionPressurePreservesBusyPaths(t *testing.T) {
	f := newFixture(t, "tcp", "tcp", "tcp", "tcp")
	f.opts[0].MaxSessions = 2
	f.cfg.Members[1].Transit = true
	f.start()
	n, relay, peer, other := f.nodes[0], f.nodes[1], f.nodes[2], f.nodes[3]
	connect := func(i int) error {
		return n.ConnectPeerEndpoint(t.Context(), f.nodes[i].ID(), f.cfg.Members[i].Endpoints[0])
	}
	require.NoError(t, connect(1))
	require.NoError(t, connect(2))
	// Sending before the peer registers this session can start a reverse dial.
	require.Eventually(t, func() bool { return peer.preferredSession(n.id, true) != nil }, time.Second, time.Millisecond)
	r := n.preferredSession(relay.ID(), true)
	s := n.preferredSession(peer.ID(), true)
	require.NotNil(t, r)
	require.NotNil(t, s)
	n.mu.Lock()
	r.lastIPTraffic = time.Now().Add(-3 * time.Minute)
	s.lastIPTraffic = time.Now().Add(-2 * time.Minute)
	n.mu.Unlock()
	received := make(chan struct{}, 1)
	_, err := n.OpenIPPort(IPPortOptions{Deliver: func(PeerID, []byte) { received <- struct{}{} }})
	require.NoError(t, err)
	out, err := peer.OpenIPPort(IPPortOptions{Deliver: func(PeerID, []byte) {}})
	require.NoError(t, err)
	require.NoError(t, out.WriteIP(n.ID(), testIPv4(f.ips[2], f.ips[0], "busy")))
	select {
	case <-received:
	case <-time.After(3 * time.Second):
		t.Fatal("missing packet on the incumbent path")
	}
	require.ErrorIs(t, connect(3), ErrQueueFull)
	require.NoError(t, n.checkSession(s))
	n.mu.Lock()
	s.lastIPTraffic = time.Now().Add(-2 * time.Minute)
	n.mu.Unlock()
	n.exchangeHello(s)
	require.NoError(t, connect(3))
	require.NoError(t, n.checkSession(r))
	require.ErrorIs(t, n.checkSession(s), net.ErrClosed)
	require.NotNil(t, n.preferredSession(other.ID(), true))
	require.Len(t, n.Paths(), 2)
}

func TestProbeRecheckSharesOneDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, tc := range []struct {
			name          string
			first, second time.Duration
			attempts      int32
			elapsed       time.Duration
			success       bool
		}{
			{"fast", 10, 0, 1, 10, true},
			{"retry wins", 1500, 10, 2, 760, true},
			{"original wins", 850, 400, 2, 850, true},
			{"both lost", 1100, 1100, 2, 1000, false},
		} {
			var calls atomic.Int32
			ping := func(ctx context.Context) (protocol.Pong, error) {
				delay := tc.first
				if calls.Add(1) == 2 {
					delay = tc.second
				}
				select {
				case <-time.After(delay * time.Millisecond):
					return protocol.Pong{}, nil
				case <-ctx.Done():
					return protocol.Pong{}, ctx.Err()
				}
			}
			start := time.Now()
			_, rtt, success := probeRound(t.Context(), time.Second, true, ping)
			require.Equal(t, tc.elapsed*time.Millisecond, time.Since(start), tc.name)
			require.Equal(t, tc.attempts, calls.Load(), tc.name)
			require.Equal(t, tc.success, success, tc.name)
			s := session{rtt: 10 * time.Millisecond}
			s.updateProbeStatsLocked(time.Now(), rtt, 100, 40, success)
			require.Equal(t, 10*time.Millisecond, s.rtt)
			require.Zero(t, s.jitter)
			require.Equal(t, !tc.success, s.failures == 1)
			if tc.attempts > 1 && tc.success {
				require.Zero(t, s.loss)
				s.updateProbeStatsLocked(time.Now(), 10*time.Millisecond, 200, 40, true)
				require.Zero(t, s.windowLoss)
				require.Zero(t, s.loss)
			}
		}
	})
}
