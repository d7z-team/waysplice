package waysplice

import (
	"context"
	"encoding/binary"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"gopkg.d7z.net/waysplice/internal/cms"
	"gopkg.d7z.net/waysplice/pki"

	"github.com/stretchr/testify/require"
)

func newGatewayFixture(t *testing.T, count int) *fixture {
	t.Helper()
	f := newFixture(t, make([]string, count+1)...)
	f.cfg.Automatic = true
	def := netip.MustParsePrefix("0.0.0.0/0")
	f.cfg.AcceptRoutes = ImportedRoutes{{Prefix: def}}
	for i := range f.opts {
		f.opts[i].MaintenanceInterval = time.Hour
		if i == 0 {
			continue
		}
		m := &f.cfg.Members[i]
		m.AnycastIPs = []netip.Addr{netip.MustParseAddr("10.13.0.200"), netip.MustParseAddr("fd42::c8")}
		m.RoutedPrefixes = []netip.Prefix{def}
		if i <= 2 {
			m.RoutedPrefixes = append(m.RoutedPrefixes, netip.MustParsePrefix("172.30.0.0/24"))
		}
		f.opts[i].Auth.Certificates = f.issue(m.IPv4, pki.Scope{AnycastIPs: m.AnycastIPs, RoutedPrefixes: m.RoutedPrefixes})
	}
	return f
}

func TestAutomaticGatewayQuality(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newGatewayFixture(t, 3)
		f.cfg.Members[1].Transit, f.cfg.Members[2].Transit = true, true
		f.start()
		a, b, c, d := f.nodes[0], f.nodes[1], f.nodes[2], f.nodes[3]
		connectPipe(t, a, b)
		connectPipe(t, a, c)
		connectPipe(t, b, c)
		connectPipe(t, c, d)
		require.NoError(t, a.startCircuit(t.Context(), []PeerID{a.id, b.id, c.id, d.id}, false, nil))
		synctest.Wait()
		vip := f.cfg.Members[1].AnycastIPs[1]
		require.ElementsMatch(t, []PeerID{b.id, c.id, d.id}, a.AnycastMembers(vip))
		for _, dst := range []netip.Addr{vip, netip.MustParseAddr("192.0.2.1")} {
			status := a.InspectDestination(dst)
			rule, gateway := a.DownstreamGateway(dst)
			require.Equal(t, rule, status.Route)
			require.Equal(t, gateway, status.Gateway)
			require.Len(t, status.Paths, 3)
			for _, row := range status.Paths {
				require.True(t, row.Eligible)
				require.True(t, row.Candidate)
				require.False(t, row.Selected)
				if row.Peer == d.id {
					require.NotNil(t, row.FirstHop)
				}
			}
		}
		left, right, relay := a.preferredSession(b.id, false), a.preferredSession(c.id, false), a.preferredSession(d.id, false)
		require.Equal(t, "relay", relay.kind)
		pick := func(port uint32) PeerID {
			t.Helper()
			key := flowKey{innerPacket: innerPacket{a.Addresses().IPv6, vip}, protocol: 17, ports: port<<16 | 53}
			id, _ := a.selectGatewayLocked(key, time.Now(), true)
			return id
		}
		sample := func(count uint32) map[PeerID]int {
			flows := make(map[PeerID]int)
			for i := range count {
				flows[pick(20000+i)]++
			}
			return flows
		}
		require.Len(t, sample(256), 3)
		left.rtt, right.rtt = 5*time.Millisecond, 8*time.Millisecond
		require.InDelta(t, 256, sample(4096)[d.id], 100)

		// 11 ms is close to 8 ms but outside the 5 ms winner's margin.
		relay.rtt = 11 * time.Millisecond
		near := sample(256)
		require.Positive(t, near[b.id])
		require.Positive(t, near[c.id])
		require.Zero(t, near[d.id])
		var before [64]PeerID
		for i := range before {
			before[i] = pick(20000 + uint32(i))
		}
		left.rtt, right.rtt = right.rtt, left.rtt
		for i, peer := range before {
			require.Equal(t, peer, pick(20000+uint32(i)))
		}
		left.rtt, right.rtt = 100*time.Millisecond, 40*time.Millisecond
		require.Equal(t, d.id, pick(20000))
		states := make(map[PeerID]string)
		for _, o := range a.InspectIP(vip) {
			if o.RouteState != "" {
				states[o.Peer] = o.RouteState
				if o.Peer == d.id {
					require.Equal(t, relay.rtt, o.RouteCost)
				}
			}
		}
		require.Equal(t, map[PeerID]string{b.id: "standby", c.id: "standby", d.id: "preferred"}, states)
		_, exit := a.DownstreamGateway(netip.MustParseAddr("192.0.2.1"))
		require.Equal(t, d.id, exit)
		_, site := a.DownstreamGateway(netip.MustParseAddr("172.30.0.7"))
		require.Equal(t, c.id, site)

		relay.loss = 0.1
		require.Equal(t, c.id, pick(20000))
		relay.loss, relay.jitter = 0, 20*time.Millisecond
		require.Equal(t, c.id, pick(20000))
		right.traffic.retryAfter = time.Now().Add(time.Second)
		require.Equal(t, d.id, pick(20000))
		relay.failures++
		require.Equal(t, b.id, pick(20000))
		left.failures++
		right.rtt, right.traffic.retryAfter = 0, time.Time{}
		require.Equal(t, c.id, pick(20000))
		relay.failures, relay.jitter = 0, 0
		a.introductions.setRetry(c.id, time.Now().Add(time.Second))
		require.Equal(t, d.id, pick(20000))
	})
}

func watchGatewayWrites(t *testing.T, f *fixture) (*IPPort, func() PeerID) {
	t.Helper()
	f.start()
	client := f.nodes[0]
	connectPipe(t, client, f.nodes[1])
	connectPipe(t, client, f.nodes[2])
	results := make(chan TransmitResult, 2)
	port, err := client.OpenIPPort(IPPortOptions{
		Deliver:         func(PeerID, []byte) {},
		ObserveTransmit: func(r TransmitResult) { results <- r },
	})
	require.NoError(t, err)
	synctest.Wait()
	return port, func() PeerID {
		t.Helper()
		synctest.Wait()
		require.Len(t, results, 1)
		result := <-results
		require.NoError(t, result.Err)
		return result.Peer
	}
}

func TestGatewaySessionGrants(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newGatewayFixture(t, 2)
		site := ImportedRoute{Prefix: netip.MustParsePrefix("172.30.0.0/24"), Via: f.cfg.Members[1].IPv6}
		f.opts[0].Topology = Topology{
			Automatic: true, Members: f.cfg.Members[:1], AcceptRoutes: append(f.cfg.AcceptRoutes, site),
		}
		f.opts[0].Auth.TrustedEntrypoints = []PeerID{f.cfg.Members[1].ID, f.cfg.Members[2].ID}
		port, next := watchGatewayWrites(t, f)
		a, b, c := f.nodes[0], f.nodes[1], f.nodes[2]
		left, right := a.preferredSession(b.id, false), a.preferredSession(c.id, false)
		left.rtt, right.rtt = 5*time.Millisecond, 100*time.Millisecond
		vip := f.cfg.Members[1].AnycastIPs[0]
		packet := testUDP4(f.ips[0], vip, 20000, 53)
		require.NoError(t, port.WriteIP(PeerID{}, packet))
		require.Equal(t, b.id, next())

		// A narrower session grant can coexist with the signed advertisement.
		left.remoteIdentity.AnycastIPs = nil
		var authorized, advertised []PeerID
		for _, o := range a.InspectIP(vip) {
			switch o.Source {
			case sessionSource:
				authorized = append(authorized, o.Peer)
			case "introduction":
				advertised = append(advertised, o.Peer)
			}
		}
		require.Equal(t, []PeerID{c.id}, authorized)
		require.ElementsMatch(t, []PeerID{b.id, c.id}, advertised)
		require.NoError(t, port.WriteIP(PeerID{}, packet))
		require.Equal(t, c.id, next())
		require.NoError(t, port.WriteIP(PeerID{}, testUDP4(f.ips[0], vip, 20001, 53)))
		require.Equal(t, c.id, next())

		dst := site.Prefix.Addr().Next()
		status := a.InspectDestination(dst)
		require.Equal(t, b.id, status.Gateway)
		require.Len(t, status.Paths, 1)
		require.Equal(t, b.id, status.Paths[0].Peer)
		require.True(t, status.Paths[0].Selected)
		routes := left.remoteIdentity.RoutedPrefixes
		left.remoteIdentity.RoutedPrefixes = nil
		def := f.cfg.AcceptRoutes[0].Prefix
		require.Equal(t, []ExitStatus{{Prefix: def, Advertised: 2, Established: 1}}, a.DefaultRoutes())
		_, exit := a.DownstreamGateway(netip.MustParseAddr("192.0.2.1"))
		require.Equal(t, c.id, exit)
		rule, gateway := a.DownstreamGateway(dst)
		require.Equal(t, site, rule)
		require.Zero(t, gateway)
		status = a.InspectDestination(dst)
		require.Zero(t, status.Gateway)
		require.Len(t, status.Paths, 1)
		require.False(t, status.Paths[0].Eligible)
		require.False(t, status.Paths[0].Selected)
		left.remoteIdentity.RoutedPrefixes = routes
		require.NoError(t, a.ApplyPathPolicy(PathPolicy{Peers: map[netip.Addr]PathMode{
			b.Addresses().IPv4: DirectOnly, b.Addresses().IPv6: RelayOnly,
		}}))
		require.Equal(t, []ExitStatus{{Prefix: def, Advertised: 1, Established: 1}}, a.DefaultRoutes())
		_, gateway = a.DownstreamGateway(dst)
		require.Zero(t, gateway)
	})
}

func TestAnycastBindingsDuringRefresh(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newGatewayFixture(t, 2)
		vip := f.cfg.Members[1].AnycastIPs[0]
		var pause atomic.Bool
		resume := make(chan struct{})
		release := sync.OnceFunc(func() { close(resume) })
		defer release()
		f.opts[0].Auth.CheckChain = func(ctx context.Context, check ChainCheck) (time.Time, error) {
			if check.Purpose == ClusterGrant && !check.Local && pause.CompareAndSwap(true, false) {
				select {
				case <-resume:
				case <-ctx.Done():
					return time.Time{}, ctx.Err()
				}
			}
			return time.Time{}, nil
		}
		port, next := watchGatewayWrites(t, f)
		a, b, c := f.nodes[0], f.nodes[1], f.nodes[2]
		left, right := a.preferredSession(b.id, false), a.preferredSession(c.id, false)
		left.rtt, right.rtt = 5*time.Millisecond, 100*time.Millisecond
		tcp := testIPv4(f.ips[0], vip, string(make([]byte, 20)))
		tcp[9], tcp[32], tcp[33] = 6, 5<<4, 2
		binary.BigEndian.PutUint16(tcp[20:], 20001)
		binary.BigEndian.PutUint16(tcp[22:], 443)
		require.NoError(t, port.WriteIP(PeerID{}, tcp))
		require.Equal(t, b.id, next())
		tcp[33] = 16
		advanceProbes(6 * time.Minute)
		left.rtt, right.rtt = 100*time.Millisecond, 5*time.Millisecond
		pause.Store(true)
		udp := testUDP4(f.ips[0], vip, 20002, 53)
		require.NoError(t, port.WriteIP(PeerID{}, udp))
		synctest.Wait()
		require.Contains(t, port.pending, vip)
		require.NoError(t, port.WriteIP(PeerID{}, tcp))
		require.Equal(t, b.id, next())
		release()
		require.Equal(t, c.id, next())
		left.rtt, right.rtt = 5*time.Millisecond, 100*time.Millisecond
		require.NoError(t, port.WriteIP(PeerID{}, udp))
		require.Equal(t, c.id, next())
		advanceProbes(6 * time.Minute)
		left.rtt, right.rtt = 5*time.Millisecond, 100*time.Millisecond
		require.NoError(t, port.WriteIP(PeerID{}, udp))
		require.Equal(t, b.id, next())
		advanceProbes(6 * time.Minute)
		left.rtt, right.rtt = 100*time.Millisecond, 5*time.Millisecond
		require.NoError(t, port.WriteIP(PeerID{}, tcp))
		require.Equal(t, c.id, next())
	})
}

func TestFullGatewayFlowTable(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newGatewayFixture(t, 2)
		port, next := watchGatewayWrites(t, f)
		a, b, c := f.nodes[0], f.nodes[1], f.nodes[2]
		vip := f.cfg.Members[1].AnycastIPs[0]
		for i := range maxFlowBindings {
			key := flowKey{innerPacket: innerPacket{f.ips[0], vip}, protocol: 17, ports: uint32(i)<<16 | 53}
			port.bindFlowLocked(key, b.id).refresh(time.Now())
		}
		send := func(src uint16) PeerID {
			t.Helper()
			require.NoError(t, port.WriteIP(PeerID{}, testUDP4(f.ips[0], vip, src, 53)))
			return next()
		}
		initial := send(20000)
		fast, slow := a.preferredSession(b.id, false), a.preferredSession(c.id, false)
		if initial == b.id {
			fast, slow = slow, fast
		}
		fast.rtt, slow.rtt = 5*time.Millisecond, 100*time.Millisecond
		require.Equal(t, initial, send(20000))
		require.Equal(t, b.id, send(2000))
		require.Len(t, port.flows, maxFlowBindings)
		advanceProbes(5 * time.Minute)
		fast.rtt, slow.rtt = 5*time.Millisecond, 100*time.Millisecond
		require.Equal(t, fast.peer, send(20000))
		require.Len(t, port.flows, 1)
	})
}

func TestChaosAnycastFirstSubmission(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newGatewayFixture(t, 2)
		vip := f.cfg.Members[1].AnycastIPs[0]
		f.opts[0].Topology = Topology{Automatic: true, Members: f.cfg.Members[:1]}
		f.opts[0].Auth.TrustedEntrypoints = []PeerID{f.cfg.Members[1].ID, f.cfg.Members[2].ID}
		f.start()
		a, b, c := f.nodes[0], f.nodes[1], f.nodes[2]
		connectPipe(t, a, b)
		connectPipe(t, a, c)
		port, err := a.OpenIPPort(IPPortOptions{Deliver: func(PeerID, []byte) {}})
		require.NoError(t, err)
		delivered := make(chan PeerID, 16)
		for _, node := range f.nodes[1:] {
			_, err = node.OpenIPPort(IPPortOptions{Deliver: func(PeerID, []byte) { delivered <- node.id }})
			require.NoError(t, err)
		}
		synctest.Wait()
		left, right := a.preferredSession(b.id, false), a.preferredSession(c.id, false)
		left.rtt, right.rtt = 5*time.Millisecond, 100*time.Millisecond
		a.shaper.setRate(a.ctx, 1)
		require.True(t, a.shaper.limiter.AllowN(time.Now(), MaxIPPacketSize+1))
		packet := testUDP4(f.ips[0], vip, 20001, 53)
		require.NoError(t, port.WriteIP(PeerID{}, packet))
		synctest.Wait()
		left.rtt, right.rtt = 100*time.Millisecond, 5*time.Millisecond
		const parallel = 8
		submitted := make(chan error, parallel)
		for range parallel {
			go func() { submitted <- port.WriteIP(PeerID{}, packet) }()
		}
		for range parallel {
			require.NoError(t, <-submitted)
		}
		synctest.Wait()
		require.Equal(t, parallel, port.ClearPending(b.id))
		require.Empty(t, port.flows)
		synctest.Wait()

		// Withdraw the new winner while it is waiting for bandwidth.
		require.NoError(t, port.WriteIP(PeerID{}, packet))
		synctest.Wait()
		advertise := func(vips []netip.Addr) {
			t.Helper()
			f.cfg.Members[2].AnycastIPs = vips
			require.NoError(t, c.ApplyTopology(t.Context(), f.cfg))
			require.True(t, cacheSignedIntroduction(t, a, cms.Object{DER: c.localIntroduction(c.policy.Load()).record}))
		}
		expect := func(peer PeerID) {
			t.Helper()
			synctest.Wait()
			require.Len(t, delivered, 1)
			require.Equal(t, peer, <-delivered)
		}
		vips := f.cfg.Members[2].AnycastIPs
		advertise(nil)
		require.NoError(t, port.WriteIP(PeerID{}, packet))
		a.shaper.setRate(a.ctx, 0)
		expect(b.id)
		require.EqualValues(t, 2, port.Stats().RejectedOutbound)
		advertise(vips)
		require.NoError(t, port.WriteIP(PeerID{}, packet))
		expect(b.id)
		require.NoError(t, port.WriteIP(PeerID{}, testUDP4(f.ips[0], vip, 20002, 53)))
		expect(c.id)
	})
}
