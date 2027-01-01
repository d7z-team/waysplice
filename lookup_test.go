package waysplice

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"errors"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"sort"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
	"weak"

	"gopkg.d7z.net/waysplice/internal/cms"
	"gopkg.d7z.net/waysplice/internal/protocol"
	"gopkg.d7z.net/waysplice/pki"

	"github.com/stretchr/testify/require"
)

func cacheSignedIntroduction(t *testing.T, n *Node, record cms.Object) bool {
	p := n.policy.Load()
	identity, intro, err := n.verifyIntroduction(t.Context(), p, record, nil)
	return err == nil && n.cacheIntroduction(p, identity, &intro, false)
}

func publishIntroduction(t *testing.T, from, to *Node, value introduction) {
	t.Helper()
	record, err := value.encodeCMS(from.Cluster().Network(), from.cred.Load().cmsSigner, true)
	require.NoError(t, err)
	require.True(t, cacheSignedIntroduction(t, to, record))
}

func TestCachedIntroductionReleasesPreviousTopology(t *testing.T) {
	f := newFixture(t, "tcp")
	f.start()
	n := f.nodes[0]
	_, err := n.ResolveIP(t.Context(), f.ips[0])
	require.NoError(t, err)
	old := weak.Make(n.policy.Load())
	require.NoError(t, n.ApplyTopology(t.Context(), f.cfg))
	require.Eventually(t, func() bool {
		runtime.GC()
		return old.Value() == nil
	}, 2*time.Second, 10*time.Millisecond)
	runtime.KeepAlive(n)
}

func TestLookupReplyAfterRequesterWithdrawal(t *testing.T) {
	f := newFixture(t, "tcp", "tcp", "tcp")
	requester := f.cfg.Members[0].ID
	var denied atomic.Bool
	f.opts[1].Auth.CheckChain = func(_ context.Context, c ChainCheck) (time.Time, error) {
		if denied.Load() && c.Member == requester {
			return time.Time{}, ErrPathPolicy
		}
		return time.Time{}, nil
	}
	// The owner reviews the query origin before producing its signed reply.
	// Commit the forwarder's new policy at that point.
	f.opts[2].Auth.CheckChain = func(ctx context.Context, c ChainCheck) (time.Time, error) {
		if c.Member == requester && denied.CompareAndSwap(false, true) {
			return time.Time{}, f.nodes[1].Revalidate(ctx)
		}
		return time.Time{}, ctx.Err()
	}
	for i := range f.opts {
		f.opts[i].MaintenanceInterval = time.Hour
		f.opts[i].DialTimeout = 4 * time.Second
	}
	f.start()
	x, forwarder, owner := f.nodes[0], f.nodes[1], f.nodes[2]
	require.NoError(t, forwarder.ConnectPeerID(t.Context(), requester))
	require.NoError(t, forwarder.ConnectPeerID(t.Context(), owner.ID()))
	s := forwarder.preferredSession(requester, false)
	require.NotNil(t, s)
	intro := x.localIntroduction(x.policy.Load())
	q, err := x.newLookupQuery(&intro, lookupQuery{Target: &owner.id})
	require.NoError(t, err)
	q.wire.BudgetNanos = int64(forwarder.o.DialTimeout)
	q.wire.Origin = q.local.direct
	body, err := q.wire.MarshalVT()
	require.NoError(t, err)
	var reply bytes.Buffer
	forwarder.handleLookup(s, &reply, body)
	require.Error(t, forwarder.checkSession(s))
	require.Zero(t, reply.Len())
	// The owner's valid reply reached the forwarder under its new policy.
	matches := forwarder.ipMatches(owner.Addresses().IPv4, nil)
	require.Len(t, matches, 1)
	require.Equal(t, owner.ID(), matches[0].Peer)
}

func TestConnectEndpointAndIPDiscovery(t *testing.T) {
	for _, network := range []string{"udp", "tcp"} {
		t.Run(network, func(t *testing.T) {
			f := newFixture(t, network, network, network, network)
			route := netip.MustParsePrefix("172.30.0.0/24")
			gateway := f.cfg.Members[3].ID
			f.cfg.Members[3].RoutedPrefixes = []netip.Prefix{netip.MustParsePrefix("172.30.0.0/16")}
			f.opts[3].Auth.Certificates = f.issue(f.ips[3], pki.Scope{RoutedPrefixes: []netip.Prefix{route}})
			f.startDiscovery(1, -1, 1, 2)
			a, n := f.nodes[0], f.nodes[3]
			_, ok := a.LookupPeer(n.Addresses().IPv4)
			require.False(t, ok)
			dst := netip.MustParseAddr("172.30.0.42")
			for _, addr := range []netip.Addr{n.Addresses().IPv4, n.Addresses().IPv6, dst} {
				got, err := a.ResolveIP(t.Context(), addr)
				require.NoError(t, err)
				require.Len(t, got, 1)
				require.Equal(t, gateway, got[0].Peer)
				require.Equal(t, n.Addresses(), got[0].Addresses)
				expected := netip.PrefixFrom(addr, addr.BitLen())
				if addr == dst {
					expected = route
				}
				require.Equal(t, expected, got[0].Prefix)
				require.True(t, time.Now().Before(got[0].ValidUntil))
				require.NotEmpty(t, got[0].Endpoints)
				got[0].Endpoints[0] = Endpoint{}
			}
			require.Len(t, a.Paths(), 1)
			if network == "udp" {
				require.Zero(t, f.sockets[0].count(f.cfg.Members[3].Endpoints[0].Address))
				require.Zero(t, f.sockets[3].count(f.cfg.Members[0].Endpoints[0].Address))
				// Live rendezvous must still reach the target despite cached answers.
				require.True(t, a.rendezvous(t.Context(), gateway).answered)
				require.Positive(t, f.sockets[0].count(f.cfg.Members[3].Endpoints[0].Address))
				require.Positive(t, f.sockets[3].count(f.cfg.Members[0].Endpoints[0].Address))
			}
			port, err := a.OpenIPPort(IPPortOptions{Deliver: func(PeerID, []byte) {}})
			require.NoError(t, err)
			require.ErrorIs(t, port.WriteIP(gateway, testIPv4(a.Addresses().IPv4, dst, "downstream")), ErrAddressUnauthorized)
			require.NoError(t, a.ConnectPeerID(t.Context(), gateway))
			rx := make(chan string, 1)
			_, err = n.OpenIPPort(IPPortOptions{Deliver: func(_ PeerID, b []byte) { rx <- string(b[20:]) }})
			require.NoError(t, err)
			require.NoError(t, port.WriteIP(PeerID{}, testIPv4(a.Addresses().IPv4, n.Addresses().IPv4, "primary")))
			select {
			case msg := <-rx:
				require.Equal(t, "primary", msg)
			case <-time.After(time.Second):
				t.Fatal("missing primary packet")
			}
		})
	}
}

func TestLookupWinnerCancelsSlowBranch(t *testing.T) {
	f := newFixture(t, "both", "both", "tcp", "tcp")
	f.opts[0].Auth.TrustedEntrypoints = []PeerID{f.cfg.Members[2].ID}
	for i := range f.opts {
		f.opts[i].Probe.Interval = time.Hour
		f.opts[i].DialTimeout = 2 * time.Second
	}
	f.startDiscovery(1, -1, -1, 2)
	a, slow, fast, owner := f.nodes[0], f.nodes[1], f.nodes[2], f.nodes[3]
	for _, ep := range []Endpoint{f.cfg.Members[1].Endpoints[1], f.cfg.Members[2].Endpoints[0]} {
		_, err := a.ConnectEndpoint(t.Context(), ep)
		require.NoError(t, err)
	}
	waitForSession(t, fast, a.id)
	s := waitForSession(t, a, slow.id)
	require.Eventually(t, func() bool {
		a.mu.Lock()
		defer a.mu.Unlock()
		return s.helloReceived > 0 && !s.probing
	}, time.Second, time.Millisecond)
	f.sockets[1].drop.Store(true)
	defer f.sockets[1].drop.Store(false)
	reply := a.rendezvous(t.Context(), owner.id)
	require.True(t, reply.answered)
	require.Contains(t, reply.advertised, f.cfg.Members[0].Endpoints[0])
	require.Contains(t, reply.endpoints, f.cfg.Members[3].Endpoints[0])
	require.Zero(t, a.ControlStatus().LookupTimeouts)
	a.mu.Lock()
	check := s.streamCheck
	a.mu.Unlock()
	require.Equal(t, noStreamCheck, check.pending)
	require.Zero(t, check.avoidUntil)
}

func TestRendezvousEndpointOrder(t *testing.T) {
	f := newFixture(t, "udp", "both", "udp")
	static := f.cfg.Members[1].Endpoints
	f.cfg.Members[1].Endpoints = []Endpoint{static[1], static[0], static[1]}
	additional := f.cfg.Members[2].Endpoints[0]
	f.opts[1].Transport.AdvertiseEndpoints = []Endpoint{additional, static[0]}
	f.start()
	a, b := f.nodes[0], f.nodes[1]
	require.True(t, cacheSignedIntroduction(t, a, cms.Object{DER: b.localIntroduction(b.policy.Load()).record}))
	a.mu.Lock()
	eps := a.endpointsLocked(b.id)
	a.mu.Unlock()
	require.Equal(t, []Endpoint{static[1], static[0], additional}, eps)
	a.punch(b.id, eps)
	for _, ep := range []Endpoint{static[0], additional} {
		require.Equal(t, 1, f.sockets[0].count(ep.Address))
	}
}

func TestIntroductionOwnsDecodedEndpoints(t *testing.T) {
	instance := InstanceID{1}
	body, err := (&protocol.Introduction{
		Instance: instance[:], Revision: 1,
		Endpoints: []*protocol.Endpoint{{
			Network: protocol.Endpoint_UDP, Ip: netip.MustParseAddr("fe80::1").AsSlice(), Zone: "mesh-lan", Port: 4242,
		}},
	}).MarshalVT()
	require.NoError(t, err)
	intro, err := parseIntroduction(body, &topologyView{}, pki.Identity{})
	require.NoError(t, err)
	clear(body)
	require.Equal(t, instance, intro.Instance)
	require.Len(t, intro.Endpoints, 1)
	require.Equal(t, "[fe80::1%mesh-lan]:4242", intro.Endpoints[0].Address.String())
}

func TestIntroductionSampleOrder(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t, "", "")
		f.cfg.Members[0].Endpoints = []Endpoint{{"tcp", netip.MustParseAddrPort("192.0.2.1:4242")}}
		var pause atomic.Bool
		var resume chan struct{}
		f.opts[0].Transport.AllowAdvertiseEndpoint = func(EndpointCandidate) bool {
			if pause.CompareAndSwap(true, false) {
				<-resume
				return false
			}
			return true
		}
		f.start()
		n, peer := f.nodes[0], f.nodes[1]
		p := n.policy.Load()
		initial := n.localIntroduction(p)
		require.NotEmpty(t, initial.record)
		for _, delay := range []time.Duration{0, introductionLifetime} {
			resume = make(chan struct{})
			pause.Store(true)
			delayed := make(chan cachedIntroduction, 1)
			go func() { delayed <- n.localIntroduction(p) }()
			synctest.Wait()
			// The newer sample reuses the record in the same clock tick.
			require.Equal(t, initial.record, n.localIntroduction(p).record)
			time.Sleep(delay)
			close(resume)
			got := <-delayed
			if delay == 0 {
				require.Equal(t, initial.record, got.record)
			} else {
				// Maintenance also renews the signed list for disconnected status queries.
				require.Greater(t, got.Revision, initial.Revision)
				require.Equal(t, initial.Endpoints, got.Endpoints)
			}
		}

		// Interrupting a scan without changing endpoints preserves dial cooldown.
		connectPipe(t, n, peer)
		synctest.Wait()
		n.scanProbes()
		synctest.Wait()
		paths := n.peers[peer.id]
		until := time.Now().Add(directRetryDelay)
		paths.directRetryAfter = until
		resume = make(chan struct{})
		pause.Store(true)
		go n.scanProbes()
		synctest.Wait()
		require.NoError(t, n.Revalidate(t.Context()))
		close(resume)
		synctest.Wait()
		n.scanProbes()
		require.Equal(t, until, paths.directRetryAfter)
	})
}

func TestIntroductionRevisionAndHelloBinding(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t, "", "", "")
		f.cfg.Members[1].Endpoints = []Endpoint{{"udp", netip.MustParseAddrPort("192.0.2.1:4242")}}
		f.startDiscovery()
		n, peer, other := f.nodes[0], f.nodes[1], f.nodes[2]
		s := &session{n: n, peer: peer.id, instance: peer.instance}
		old := peer.localIntroduction(peer.policy.Load())
		n.receiveHello(s, hello{Sequence: 1, Record: other.localIntroduction(other.policy.Load()).wire.forward})
		require.Empty(t, n.ipMatches(f.ips[2], nil))
		s.instance = other.instance
		n.receiveHello(s, hello{Sequence: 2, Record: old.wire.forward})
		require.Empty(t, n.ipMatches(f.ips[1], nil))
		s.instance = peer.instance
		n.receiveHello(s, hello{Sequence: 4, SeenRevision: 7, Record: old.wire.forward})
		require.Equal(t, old.Revision, n.newHello(s).SeenRevision)

		// The newer signature was generated after a clock rollback and
		// arrived on an earlier stream than the last acknowledgement.
		next := old.introduction
		next.Endpoints = nil
		next.Revision++
		next.Expires = old.Expires.Add(-6 * time.Second)
		current, err := next.encodeCMS(peer.Cluster().Network(), peer.cred.Load().cmsSigner, true)
		require.NoError(t, err)
		wire, err := current.Forward(f.ca)
		require.NoError(t, err)
		n.receiveHello(s, hello{Sequence: 3, SeenRevision: 2, Record: wire})
		require.EqualValues(t, 7, s.ackedRevision)
		require.Equal(t, next.Revision, n.newHello(s).SeenRevision)
		require.NoError(t, n.ApplyTopology(t.Context(), f.opts[0].Topology))
		n.receiveHello(s, hello{Sequence: 5, Record: old.wire.forward})
		require.Equal(t, next.Revision, n.newHello(s).SeenRevision)
		require.Empty(t, n.ipMatches(f.ips[1], nil)[0].Endpoints)

		next.Endpoints = old.Endpoints
		conflict, err := next.encodeCMS(peer.Cluster().Network(), peer.cred.Load().cmsSigner, true)
		require.NoError(t, err)
		require.False(t, cacheSignedIntroduction(t, n, conflict))
		time.Sleep(55 * time.Second)
		n.prunePaths()
		require.Zero(t, n.newHello(s).SeenRevision)
		n.receiveHello(s, hello{Sequence: 6, Record: old.wire.forward})
		require.Empty(t, n.ipMatches(f.ips[1], nil))
		time.Sleep(11 * time.Second)
		n.prunePaths()
		require.Empty(t, n.introductions.retired)
	})
}

func TestSharedEndpointFollowsSignedIntroductions(t *testing.T) {
	f := newFixture(t, "tcp", "tcp", "tcp")
	f.startDiscovery()
	n, a, b := f.nodes[0], f.nodes[1], f.nodes[2]
	shared, moved := f.cfg.Members[1].Endpoints[0], f.cfg.Members[2].Endpoints[0]
	var revision uint64
	publish := func(peer *Node, ep Endpoint) {
		t.Helper()
		intro := peer.localIntroduction(peer.policy.Load()).introduction
		intro.Endpoints = []Endpoint{ep}
		revision++
		intro.Revision = revision
		publishIntroduction(t, peer, n, intro)
	}
	require.NoError(t, n.SetPeerPathPolicy(a.id, RelayOnly))
	require.NoError(t, n.SetPeerPathPolicy(b.id, RelayOnly))
	publish(a, shared)
	publish(b, shared)
	publish(a, moved)
	require.False(t, n.endpointAllowed(shared.Network, shared.Address, false))
	require.False(t, n.endpointAllowed(moved.Network, moved.Address, false))
	require.NoError(t, n.SetPeerPathPolicy(b.id, Auto))
	require.True(t, n.endpointAllowed(shared.Network, shared.Address, false))
	require.False(t, n.endpointAllowed(moved.Network, moved.Address, false))
}

// Let both registration probes finish before injecting an observation.
func waitForInitialHello(t *testing.T, a, b *Node) {
	t.Helper()
	for _, n := range []*Node{a, b} {
		require.Eventually(t, func() bool {
			n.mu.Lock()
			defer n.mu.Unlock()
			return n.probes.active == 0
		}, 2*time.Second, time.Millisecond)
	}
}

func TestHiddenIntroduction(t *testing.T) {
	f := newFixture(t, "both", "both", "both")
	target := f.cfg.Members[0].ID
	prefix := netip.MustParsePrefix("172.30.9.0/24")
	f.cfg.Members[0].RoutedPrefixes = []netip.Prefix{prefix}
	f.opts[0].Auth.Certificates = f.issue(f.ips[0], pki.Scope{RoutedPrefixes: []netip.Prefix{prefix}})
	f.opts[0].Transport.HideEndpoints = true
	f.opts[0].Transport.AdvertiseEndpoints = []Endpoint{{"udp", netip.MustParseAddrPort("203.0.113.7:4444")}}
	for i := range f.opts {
		f.opts[i].MaintenanceInterval = time.Hour
	}
	for _, i := range []int{0, 2} {
		f.opts[i].Auth.TrustedEntrypoints = []PeerID{f.cfg.Members[1].ID}
	}
	f.startDiscovery()
	h, relay, visitor := f.nodes[0], f.nodes[1], f.nodes[2]
	_, ok := visitor.PreferredPath(target)
	require.False(t, ok)
	_, err := h.ConnectEndpoint(t.Context(), f.cfg.Members[1].Endpoints[0])
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		p, ok := relay.PreferredPath(target)
		return ok && p.Transport == "udp" && p.Endpoint.IsValid()
	}, time.Second, time.Millisecond)
	// Report a NAT mapping on the actual QUIC adjacency and inspect H's signed reply.
	waitForInitialHello(t, relay, h)
	s := relay.preferredSession(target, true)
	report := relay.newHello(s)
	report.Observed = netip.MustParseAddrPort("198.51.100.8:45001")
	report.SeenRevision = 0
	raw, err := s.request(t.Context(), protocol.Op_HELLO, report.message(), protocol.MaxControlFrame)
	require.NoError(t, err)
	response, ok := parseHello(raw)
	require.True(t, ok)
	h.mu.Lock()
	observations := len(h.observations)
	h.mu.Unlock()
	require.Zero(t, observations)

	record, err := s.restoreIntroduction(response.Record)
	require.NoError(t, err)
	require.Less(t, len(response.Record), len(record.DER)-len(f.ca.Raw))
	_, intro, err := relay.verifyIntroduction(t.Context(), relay.policy.Load(), record, nil)
	require.NoError(t, err)
	require.Empty(t, intro.Endpoints)
	require.Equal(t, []netip.Prefix{prefix}, intro.RoutedPrefixes)
	require.True(t, h.rendezvous(t.Context(), relay.id).answered)
	relay.mu.Lock()
	origin := relay.introductions.byPeer[target].record
	relay.mu.Unlock()
	require.Equal(t, record.DER, origin)
	_, err = visitor.ConnectEndpoint(t.Context(), f.cfg.Members[1].Endpoints[1])
	require.NoError(t, err)
	// The live query reaches H via the relay. Its signed reply must not be
	// accompanied by a packet that reveals H's source address to the visitor.
	require.True(t, visitor.rendezvous(t.Context(), target).answered)
	require.Zero(t, f.sockets[0].count(f.cfg.Members[2].Endpoints[0].Address))
	visitor.mu.Lock()
	answer := visitor.introductions.byPeer[target].record
	visitor.mu.Unlock()
	require.Equal(t, record.DER, answer)

	// An offline H can only be discovered from the relay's cached signature.
	require.NoError(t, h.Close())
	require.NoError(t, visitor.Revalidate(t.Context()))
	for _, ip := range []netip.Addr{h.Addresses().IPv4, h.Addresses().IPv6, prefix.Addr().Next()} {
		matches, err := visitor.ResolveIP(t.Context(), ip)
		require.NoError(t, err)
		require.Len(t, matches, 1)
		require.Equal(t, target, matches[0].Peer)
		require.Empty(t, matches[0].Endpoints)
		want := netip.PrefixFrom(ip, ip.BitLen())
		if prefix.Contains(ip) {
			want = prefix
		}
		require.Equal(t, want, matches[0].Prefix)
	}
}

func TestNATObservationExpiry(t *testing.T) {
	f := newFixture(t, "", "")
	opts := f.opts[0]
	opts.Topology = f.cfg
	for i := range maxIntroductionEndpoints {
		opts.Transport.AdvertiseEndpoints = append(opts.Transport.AdvertiseEndpoints,
			Endpoint{"udp", netip.AddrPortFrom(netip.MustParseAddr("192.0.2.1"), uint16(i+1))})
	}
	n, err := New(t.Context(), opts)
	require.NoError(t, err)
	defer n.Close()

	reporter := f.cfg.Members[1].ID
	live := observer{reporter, true}
	mapping := netip.MustParseAddrPort("[2001:db8::1]:45001")
	n.observations[live] = observation{endpoint: mapping, expires: time.Now().Add(time.Minute)}
	stale := observer{reporter, false}
	expired := observation{endpoint: netip.MustParseAddrPort("192.0.2.2:45002"), expires: time.Now().Add(-time.Second)}
	n.observations[stale] = expired

	endpoints, _, err := n.introductionEndpoints(n.policy.Load(), true)
	require.NoError(t, err)
	require.Equal(t, opts.Transport.AdvertiseEndpoints, endpoints)
	n.prunePaths()
	require.Len(t, n.observations, 1)

	n.o.Transport.AdvertiseEndpoints = nil
	n.observations[stale] = expired
	endpoints, _, err = n.introductionEndpoints(n.policy.Load(), true)
	require.NoError(t, err)
	require.Equal(t, []Endpoint{{"udp", mapping}}, endpoints)
}

func TestUplinkAdvertisementPolicy(t *testing.T) {
	f := newFixture(t, "")
	l, err := net.Listen("tcp6", "[::]:0")
	if err != nil {
		t.Skip("TCP6 unavailable")
	}
	defer l.Close()
	o := f.opts[0]
	o.Topology = f.cfg
	o.Transport.TCP6 = l
	allowed := false
	o.Transport.AllowAdvertiseEndpoint = func(c EndpointCandidate) bool {
		return allowed && c.Source == EndpointFromUplink
	}
	n, err := New(t.Context(), o)
	require.NoError(t, err)
	defer n.Close()
	ip := netip.MustParseAddr("2001:db8:1::1")
	n.UpdateUplinkIPv6(ip)
	require.Empty(t, n.localIntroduction(n.policy.Load()).Endpoints)
	allowed = true
	want := Endpoint{"tcp", netip.AddrPortFrom(ip, addrPort(l.Addr()).Port())}
	record := n.localIntroduction(n.policy.Load())
	require.Equal(t, []Endpoint{want}, record.Endpoints)
	n.AdvertisedEndpoints()[0] = Endpoint{}
	n.UpdateUplinkIPv6(ip)
	require.Equal(t, record.record, n.localIntroduction(n.policy.Load()).record)
	require.Equal(t, []Endpoint{want}, n.AdvertisedEndpoints())
	for _, invalid := range []string{"192.0.2.1", "fe80::1", "fd13::1", "2001:db8::1%tun"} {
		n.UpdateUplinkIPv6(netip.MustParseAddr(invalid))
		require.Empty(t, n.localIntroduction(n.policy.Load()).Endpoints)
	}
	n.o.Transport.HideEndpoints = true
	n.UpdateUplinkIPv6(ip)
	require.Empty(t, n.localIntroduction(n.policy.Load()).Endpoints)
}

func TestHelloRetainsUsableNATMapping(t *testing.T) {
	f := newFixture(t, "udp", "udp")
	mapping := Endpoint{"udp", netip.MustParseAddrPort("[2001:db8::1]:45001")}
	route := netip.MustParsePrefix("172.30.0.0/24")
	f.cfg.Members[1].RoutedPrefixes = []netip.Prefix{route}
	f.opts[1].Auth.Certificates = f.issue(f.ips[1], pki.Scope{RoutedPrefixes: []netip.Prefix{route}})
	reporter := f.cfg.Members[0].ID
	configured := f.cfg.Members[1].Endpoints[0]
	// Denied entries must not consume the introduction's fixed endpoint budget.
	for port := 1; port <= maxIntroductionEndpoints; port++ {
		f.opts[1].Transport.AdvertiseEndpoints = append(f.opts[1].Transport.AdvertiseEndpoints,
			Endpoint{"tcp", netip.AddrPortFrom(configured.Address.Addr(), uint16(port))})
	}
	f.opts[1].Transport.AdvertiseEndpoints = append(f.opts[1].Transport.AdvertiseEndpoints, configured)
	var publishMapping atomic.Bool
	publishMapping.Store(true)
	f.opts[1].Transport.AllowAdvertiseEndpoint = func(c EndpointCandidate) bool {
		switch c.Source {
		case EndpointFromListener:
			return c.Endpoint == configured && c.Observer == (PeerID{})
		case EndpointFromObservation:
			return c.Endpoint == mapping && c.Observer == reporter && publishMapping.Load()
		default:
			return false
		}
	}
	f.opts[0].MaintenanceInterval = time.Hour
	f.opts[1].MaintenanceInterval = time.Hour
	f.startDiscovery(1, -1)
	observer, target := f.nodes[0], f.nodes[1]
	waitForInitialHello(t, observer, target)
	s := observer.preferredSession(target.ID(), true)
	require.NotNil(t, s)
	for _, port := range []uint16{mapping.Address.Port(), mapping.Address.Port() + 1} {
		report := observer.newHello(s)
		report.Observed = netip.AddrPortFrom(mapping.Address.Addr(), port)
		_, err := s.request(t.Context(), protocol.Op_HELLO, report.message(), protocol.MaxControlFrame)
		require.NoError(t, err)
	}
	matches, err := observer.RefreshIP(t.Context(), route.Addr().Next())
	require.NoError(t, err)
	require.Len(t, matches, 1)
	require.Equal(t, []Endpoint{configured, mapping}, matches[0].Endpoints)
	publishMapping.Store(false)
	matches, err = observer.RefreshIP(t.Context(), route.Addr().Next())
	require.NoError(t, err)
	require.Equal(t, []Endpoint{configured}, matches[0].Endpoints)
}

func TestNATObservationsInOneClockTick(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		paths := newTestPaths(t, "udp", "udp")
		older, newer := paths.sessions[0], paths.sessions[1]
		n := older.n
		p := n.policy.Load()
		v4 := Endpoint{"udp", netip.MustParseAddrPort("192.0.2.1:45001")}
		v6 := Endpoint{"udp", netip.MustParseAddrPort("[2001:db8::2]:45002")}
		n.receiveHello(older, hello{Sequence: 1, Observed: v4.Address})
		n.receiveHello(older, hello{Sequence: 2, Observed: v6.Address})
		require.Equal(t, []Endpoint{v6, v4}, n.localIntroduction(p).Endpoints)

		// Taking over an unchanged mapping must not promote it.
		n.receiveHello(newer, hello{Sequence: 1, Observed: v4.Address})
		n.receiveHello(older, hello{Sequence: 3, Observed: netip.MustParseAddrPort("192.0.2.1:45003")})
		require.Equal(t, []Endpoint{v6, v4}, n.localIntroduction(p).Endpoints)
		n.removeSessionLocked(older)
		require.Equal(t, []Endpoint{v4, v6}, n.localIntroduction(p).Endpoints)
	})
}

func TestChaosNATObservationOrder(t *testing.T) {
	f := newFixture(t, "udp", "udp", "udp")
	for i := range f.opts {
		f.opts[i].MaintenanceInterval = time.Hour
	}
	f.opts[0].Transport.AllowAdvertiseEndpoint = func(c EndpointCandidate) bool {
		return c.Source == EndpointFromObservation && c.Endpoint.Address.Addr().Is6()
	}
	f.start()
	n, b, c := f.nodes[0], f.nodes[1], f.nodes[2]
	require.NoError(t, n.ConnectPeerID(t.Context(), b.id))
	require.NoError(t, n.ConnectPeerID(t.Context(), c.id))
	older, other := waitForSession(t, n, b.id), waitForSession(t, n, c.id)
	_, err := b.ConnectEndpoint(t.Context(), f.cfg.Members[0].Endpoints[0])
	require.NoError(t, err)
	var newer *session
	require.Eventually(t, func() bool {
		n.mu.Lock()
		defer n.mu.Unlock()
		for _, path := range n.peers[b.id].sessions {
			if path != older {
				newer = path
				return true
			}
		}
		return false
	}, time.Second, time.Millisecond)

	first := Endpoint{"udp", netip.MustParseAddrPort("[2001:db8::1]:45001")}
	second := Endpoint{"udp", netip.MustParseAddrPort("[2001:db8::2]:45002")}
	current := Endpoint{"udp", netip.MustParseAddrPort("[2001:db8::3]:45003")}
	n.receiveHello(older, hello{Sequence: 500, Observed: first.Address})
	n.receiveHello(other, hello{Sequence: 100, Observed: second.Address})
	n.receiveHello(newer, hello{Sequence: 102, SeenRevision: 77, Observed: current.Address})
	intro := n.localIntroduction(n.policy.Load())
	require.Equal(t, []Endpoint{current, second}, intro.Endpoints)
	n.receiveHello(older, hello{Sequence: 501, Observed: first.Address})
	for _, seq := range []uint64{101, 99, 102, 100} {
		n.receiveHello(newer, hello{Sequence: seq, SeenRevision: 33, Observed: first.Address})
	}
	n.mu.Lock()
	confirmed := newer.ackedRevision
	n.mu.Unlock()
	require.EqualValues(t, 77, confirmed)
	n.receiveHello(other, hello{Sequence: 101, Observed: second.Address})
	require.Equal(t, intro.record, n.localIntroduction(n.policy.Load()).record)
	newer.close()
	require.Eventually(t, func() bool {
		return slices.Equal(n.localIntroduction(n.policy.Load()).Endpoints, []Endpoint{second, current})
	}, time.Second, time.Millisecond)
	n.UpdateUplinkIPv6(current.Address.Addr())
	n.UpdateUplinkIPv6(netip.Addr{})
	n.receiveHello(older, hello{Sequence: 502, Observed: current.Address})
	require.Equal(t, []Endpoint{second}, n.localIntroduction(n.policy.Load()).Endpoints)
	n.UpdateUplinkIPv6(current.Address.Addr())
	n.receiveHello(older, hello{Sequence: 503, Observed: current.Address})
	require.ElementsMatch(t, []Endpoint{second, current}, n.localIntroduction(n.policy.Load()).Endpoints)
}

func TestDownstreamDiscoveryAcrossBranches(t *testing.T) {
	// The visitor can only reach the six gateways through the same neighbor.
	f := newFixture(t, "tcp", "tcp", "tcp", "tcp", "tcp", "tcp", "tcp", "tcp")
	dst := netip.MustParseAddr("172.30.0.42")
	for i := 2; i < len(f.opts); i++ {
		prefix := netip.PrefixFrom(dst, 22+i-2).Masked()
		f.cfg.Members[i].RoutedPrefixes = []netip.Prefix{prefix}
		f.opts[i].Auth.Certificates = f.issue(f.ips[i], pki.Scope{RoutedPrefixes: []netip.Prefix{prefix}})
	}
	f.startDiscovery(1, -1, 1, 1, 1, 1, 1, 1)
	a, hub := f.nodes[0], f.nodes[1]
	got, err := a.ResolveIP(t.Context(), dst)
	require.NoError(t, err)
	require.Len(t, got, 6)
	for _, leaf := range f.nodes[2:] {
		leaf.mu.Lock()
		queries := len(leaf.recentLookups)
		leaf.mu.Unlock()
		require.Positive(t, queries, "search skipped branch %v", leaf.id)
	}
	for i, m := range got {
		require.Equal(t, 27-i, m.Prefix.Bits())
		require.Equal(t, f.nodes[7-i].id, m.Peer)
	}
	require.Len(t, a.Paths(), 1)
	g := f.nodes[7]
	self := f.cfg.Members[7].Clone()
	self.RoutedPrefixes = nil
	require.NoError(t, g.ApplyTopology(t.Context(), Topology{Network: "lab", Members: []Member{self}}))
	require.Eventually(t, func() bool {
		hub.mu.Lock()
		defer hub.mu.Unlock()
		i := hub.introductions.byPeer[g.id]
		return len(i.record) > 0 && len(i.RoutedPrefixes) == 0
	}, 2*time.Second, 10*time.Millisecond)
	got, err = a.RefreshIP(t.Context(), dst)
	require.NoError(t, err)
	require.Len(t, got, 5)
}

func TestRefreshIPWithCachedDefault(t *testing.T) {
	f := newFixture(t, "tcp", "tcp", "tcp", "tcp")
	dst := netip.MustParseAddr("172.30.0.42")
	site := netip.PrefixFrom(dst, 24).Masked()
	for i, prefix := range []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), site} {
		routes := []netip.Prefix{prefix}
		f.cfg.Members[i+2].RoutedPrefixes = routes
		f.opts[i+2].Auth.Certificates = f.issue(f.ips[i+2], pki.Scope{RoutedPrefixes: routes})
	}
	f.opts[1].Auth.TrustedEntrypoints = []PeerID{f.cfg.Members[3].ID}
	f.startDiscovery(1, -1, 1, -1)
	visitor, hub, gateway := f.nodes[0], f.nodes[1], f.nodes[3]
	initial, err := visitor.ResolveIP(t.Context(), dst)
	require.NoError(t, err)
	require.Len(t, initial, 1)
	require.Zero(t, initial[0].Prefix.Bits())
	_, err = hub.ConnectEndpoint(t.Context(), f.cfg.Members[3].Endpoints[0])
	require.NoError(t, err)
	cached, err := visitor.ResolveIP(t.Context(), dst)
	require.NoError(t, err)
	require.Len(t, cached, 1)
	require.Equal(t, initial[0].Peer, cached[0].Peer)
	matches, err := visitor.RefreshIP(t.Context(), dst)
	require.NoError(t, err)
	require.Len(t, matches, 2)
	require.Equal(t, gateway.ID(), matches[0].Peer)
	require.Equal(t, site, matches[0].Prefix)
	require.Equal(t, initial[0].Peer, matches[1].Peer)
	require.Len(t, visitor.Paths(), 1)

	// The visitor still has the site's valid record after the hub stops returning it.
	require.NoError(t, hub.SetPeerPathPolicy(gateway.ID(), Blocked))
	refreshed, err := visitor.RefreshIP(t.Context(), dst)
	require.NoError(t, err)
	require.Len(t, refreshed, 1)
	require.Equal(t, initial[0].Peer, refreshed[0].Peer)
	cached, err = visitor.ResolveIP(t.Context(), dst)
	require.NoError(t, err)
	require.Len(t, cached, 2)
	require.Equal(t, gateway.ID(), cached[0].Peer)
	_, err = visitor.RefreshIP(t.Context(), gateway.Addresses().IPv4)
	require.ErrorIs(t, err, ErrInvalidPacketAddress)
}

func TestChaosMultiHopRefresh(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t, "", "", "", "", "")
		wide := netip.MustParsePrefix("172.30.0.0/16")
		site := netip.MustParsePrefix("172.30.1.0/24")
		dst := site.Addr().Next()
		vip := netip.MustParseAddr("fd42::c8")
		f.cfg.Automatic = true
		f.cfg.AcceptRoutes = ImportedRoutes{{Prefix: wide}}
		var slowReplica atomic.Bool
		f.opts[4].Auth.CheckChain = func(ctx context.Context, c ChainCheck) (time.Time, error) {
			if c.Member == f.cfg.Members[0].ID && slowReplica.CompareAndSwap(true, false) {
				<-ctx.Done()
			}
			return time.Time{}, ctx.Err()
		}
		gateway := &f.cfg.Members[3]
		gateway.RoutedPrefixes = []netip.Prefix{wide}
		for i := 3; i < len(f.opts); i++ {
			m := &f.cfg.Members[i]
			m.AnycastIPs = []netip.Addr{vip}
			f.opts[i].Auth.Certificates = f.issue(m.IPv4, pki.Scope{AnycastIPs: m.AnycastIPs, RoutedPrefixes: m.RoutedPrefixes})
		}
		f.start()
		a, first, second, g, replica := f.nodes[0], f.nodes[1], f.nodes[2], f.nodes[3], f.nodes[4]
		connectPipe(t, a, first)
		connectPipe(t, first, second)
		connectPipe(t, second, g)
		connectPipe(t, second, replica)
		synctest.Wait()
		// Waiting for another branch after a valid answer doesn't implicate the first hop.
		slowReplica.Store(true)
		matches, err := a.ResolveIP(t.Context(), dst)
		require.NoError(t, err)
		require.Equal(t, wide, matches[0].Prefix)
		synctest.Wait()
		require.False(t, slowReplica.Load())
		require.Zero(t, a.preferredSession(first.id, true).streamCheck.avoidUntil)
		matches, err = a.RefreshIP(t.Context(), vip)
		require.NoError(t, err)
		require.Len(t, matches, 2)

		// Both relays answer from stale caches before the gateway replies.
		gateway.RoutedPrefixes = []netip.Prefix{site}
		require.NoError(t, g.ApplyTopology(t.Context(), f.cfg))
		matches, err = a.RefreshIP(t.Context(), dst)
		require.NoError(t, err)
		require.Len(t, matches, 1)
		require.Equal(t, site, matches[0].Prefix)
		_, selected := a.DownstreamGateway(dst)
		require.Equal(t, g.id, selected)

		// Only the second relay has received the route withdrawal.
		gateway.RoutedPrefixes = nil
		require.NoError(t, g.ApplyTopology(t.Context(), f.cfg))
		g.exchangeHello(g.preferredSession(second.id, true))
		require.Empty(t, second.ipMatches(dst, nil))
		require.NotEmpty(t, first.ipMatches(dst, nil))
		_, err = a.RefreshIP(t.Context(), dst)
		require.ErrorIs(t, err, ErrPeerUnavailable)
		_, selected = a.DownstreamGateway(dst)
		require.Zero(t, selected)

		// The gateway itself must reply even after withdrawing its last VIP.
		gateway.AnycastIPs = nil
		require.NoError(t, g.ApplyTopology(t.Context(), f.cfg))
		matches, err = a.RefreshIP(t.Context(), vip)
		require.NoError(t, err)
		require.Len(t, matches, 1)
		require.Equal(t, replica.id, matches[0].Peer)
		require.Equal(t, matches, a.ipMatches(vip, nil))
	})
}

func TestLookupReplyUsesObjectCertificate(t *testing.T) {
	f := newFixture(t, "tcp", "tcp")
	wide := netip.MustParsePrefix("172.30.0.0/16")
	narrow := netip.MustParsePrefix("172.30.9.0/24")
	f.cfg.Members[1].RoutedPrefixes = []netip.Prefix{wide}
	f.opts[1].Auth.Certificates = f.issue(f.ips[1], pki.Scope{RoutedPrefixes: []netip.Prefix{narrow}})
	f.start()
	a, g := f.nodes[0], f.nodes[1]
	intro := g.localIntroduction(g.policy.Load()).introduction
	require.Equal(t, []netip.Prefix{narrow}, intro.RoutedPrefixes)
	intro.RoutedPrefixes = []netip.Prefix{wide}
	validSignature, err := intro.encodeCMS(g.Cluster().Network(), g.cred.Load().cmsSigner, true)
	require.NoError(t, err)
	_, accepted := a.learnLookupReply(t.Context(), &lookupQuery{IP: netip.MustParseAddr("172.30.8.1")}, &lookupReply{object: validSignature})
	require.False(t, accepted)
	require.NoError(t, a.ConnectPeer(t.Context(), f.ips[1]))
	got, err := a.ResolveIP(t.Context(), netip.MustParseAddr("172.30.9.1"))
	require.NoError(t, err)
	require.Equal(t, narrow, got[0].Prefix)
}

func TestLookupReplyAfterRouteWithdrawal(t *testing.T) {
	f := newFixture(t, "tcp", "tcp")
	route := netip.MustParsePrefix("172.30.0.0/24")
	f.cfg.Members[1].RoutedPrefixes = []netip.Prefix{route}
	f.opts[1].Auth.Certificates = f.issue(f.ips[1], pki.Scope{RoutedPrefixes: []netip.Prefix{route}})
	f.startDiscovery()
	visitor, gateway := f.nodes[0], f.nodes[1]
	older := gateway.localIntroduction(gateway.policy.Load())
	member := f.cfg.Members[1].Clone()
	member.RoutedPrefixes = nil
	require.NoError(t, gateway.ApplyTopology(t.Context(), Topology{Network: f.cfg.Network, Members: []Member{member}}))
	current := gateway.localIntroduction(gateway.policy.Load())
	require.True(t, cacheSignedIntroduction(t, visitor, cms.Object{DER: current.record}))

	// A delayed answer cannot satisfy a query for a withdrawn route.
	reply := lookupReply{object: cms.Object{DER: older.record}}
	_, ok := visitor.learnLookupReply(t.Context(), &lookupQuery{IP: route.Addr().Next()}, &reply)
	require.False(t, ok)
	_, ok = visitor.learnLookupReply(t.Context(), &lookupQuery{IP: member.IPv4}, &reply)
	require.True(t, ok)
	require.Equal(t, current.record, reply.object.DER)
}

func TestConcurrentResolveCancellation(t *testing.T) {
	for _, mode := range []string{"cancel", "deadline"} {
		t.Run(mode, func(t *testing.T) {
			f := newFixture(t, "tcp", "tcp", "tcp")
			addr := netip.MustParseAddr("172.30.0.42")
			routes := []netip.Prefix{netip.PrefixFrom(addr, 24).Masked()}
			f.cfg.Members[2].RoutedPrefixes = routes
			f.opts[2].Auth.Certificates = f.issue(f.ips[2], pki.Scope{RoutedPrefixes: routes})
			waiting, release := make(chan struct{}, 1), make(chan struct{})

			var armed atomic.Bool
			f.opts[1].Auth.CheckChain = func(ctx context.Context, c ChainCheck) (time.Time, error) {
				if armed.Load() && c.Member == f.cfg.Members[0].ID && c.Usage == x509.ExtKeyUsageCodeSigning {
					select {
					case waiting <- struct{}{}:
					default:
					}
					select {
					case <-release:
					case <-ctx.Done():
						return time.Time{}, ctx.Err()
					}
				}
				return time.Time{}, nil
			}
			for i := range f.opts {
				f.opts[i].DialTimeout = 3 * time.Second
				f.opts[i].MaintenanceInterval = time.Hour
			}
			f.startDiscovery(1, -1, 1)
			a := f.nodes[0]
			armed.Store(true)
			var ctx context.Context
			var cancel context.CancelFunc
			if mode == "deadline" {
				ctx, cancel = context.WithTimeout(t.Context(), 350*time.Millisecond)
			} else {
				ctx, cancel = context.WithCancel(t.Context())
			}
			defer cancel()
			first, second := make(chan error, 1), make(chan error, 1)
			go func() { _, err := a.ResolveIP(ctx, addr); first <- err }()
			select {
			case <-waiting:
			case <-time.After(time.Second):
				t.Fatal("query did not reach hub")
			}
			go func() { _, err := a.RefreshIP(t.Context(), addr); second <- err }()
			require.Eventually(t, func() bool {
				a.mu.Lock()
				defer a.mu.Unlock()
				r := a.resolutions[addr]
				return r != nil && r.waiters == 2
			}, time.Second, 5*time.Millisecond)
			if mode == "cancel" {
				cancel()
				require.ErrorIs(t, <-first, context.Canceled)
			} else {
				require.ErrorIs(t, <-first, context.DeadlineExceeded)
			}
			close(release)
			require.NoError(t, <-second)
			require.Len(t, a.Paths(), 1)
		})
	}
}

func TestGatewayIntroductionBudget(t *testing.T) {
	f := newFixture(t, "tcp")
	member := &f.cfg.Members[0]
	grant := netip.MustParsePrefix("172.16.0.0/16")
	wide := f.issue(member.IPv4, pki.Scope{RoutedPrefixes: []netip.Prefix{grant}})
	routes := make([]netip.Prefix, 7000)
	for i := range routes {
		routes[i] = netip.PrefixFrom(netip.AddrFrom4([4]byte{172, 16, byte(i >> 8), byte(i)}), 32)
	}
	member.RoutedPrefixes = routes
	opts := f.opts[0]
	opts.Auth.Certificates = wide
	opts.Topology = f.cfg
	_, err := New(t.Context(), opts)
	require.ErrorIs(t, err, pki.ErrDocumentTooLarge)

	// The same topology fits while the object signer authorizes a single route.
	narrow := f.issue(member.IPv4, pki.Scope{RoutedPrefixes: routes[:1]})
	f.opts[0].Auth.Certificates = narrow
	f.start()
	n := f.nodes[0]
	require.ErrorIs(t, n.ReloadCertificates(t.Context(), wide), pki.ErrDocumentTooLarge)
	first, err := n.ResolveIP(t.Context(), routes[0].Addr())
	require.NoError(t, err)
	require.Equal(t, routes[0], first[0].Prefix)
	require.Equal(t, grantLeaf(t, narrow).SerialNumber.String(), n.ControlStatus().GrantSerial)

	member.RoutedPrefixes = routes[:1]
	require.NoError(t, n.ApplyTopology(t.Context(), f.cfg))
	require.NoError(t, n.ReloadCertificates(t.Context(), wide))
	member.RoutedPrefixes = routes
	require.ErrorIs(t, n.ApplyTopology(t.Context(), f.cfg), pki.ErrDocumentTooLarge)
	require.Equal(t, routes[:1], n.localIntroduction(n.policy.Load()).RoutedPrefixes)

	// Fill the record up to the last host route that fits, leaving room for
	// several observations. The exact count depends on the actual certificate.
	base := n.localIntroduction(n.policy.Load()).introduction
	end := sort.Search(len(routes), func(i int) bool {
		base.RoutedPrefixes = routes[:i+1]
		_, err := base.encodeCMS(n.Cluster().Network(), n.cred.Load().cmsSigner, false)
		return errors.Is(err, pki.ErrDocumentTooLarge)
	})
	require.Greater(t, end, 10)
	member.RoutedPrefixes = routes[:end-4]
	require.NoError(t, n.ApplyTopology(t.Context(), f.cfg))
	n.mu.Lock()
	for i := range 15 {
		n.observations[observer{peer: labPeer(netip.AddrFrom4([4]byte{10, 13, 0, byte(i + 2)}))}] = observation{
			endpoint: netip.AddrPortFrom(netip.MustParseAddr("192.0.2.1"), uint16(12000+i)),
			expires:  time.Now().Add(time.Minute),
		}
	}
	n.mu.Unlock()
	local := n.localIntroduction(n.policy.Load())
	_, intro, err := n.verifyIntroduction(t.Context(), n.policy.Load(), cms.Object{DER: local.record}, nil)
	require.NoError(t, err)
	require.Greater(t, len(intro.Endpoints), len(member.Endpoints))
	require.Less(t, len(intro.Endpoints), len(local.candidates))
	require.Equal(t, member.Endpoints[0], intro.Endpoints[0])
	require.Equal(t, local.candidates[:len(intro.Endpoints)], intro.Endpoints)
	require.Equal(t, member.RoutedPrefixes, intro.RoutedPrefixes)
	intro.Endpoints = local.candidates[:len(intro.Endpoints)+1]
	_, err = intro.encodeCMS(n.Cluster().Network(), n.cred.Load().cmsSigner, true)
	require.ErrorIs(t, err, pki.ErrDocumentTooLarge)
	for _, dst := range []netip.Addr{member.IPv6, member.RoutedPrefixes[len(member.RoutedPrefixes)-1].Addr()} {
		matches, err := n.ResolveIP(t.Context(), dst)
		require.NoError(t, err)
		require.Equal(t, member.ID, matches[0].Peer)
	}
}

func TestLookupMissesYieldToNewRecords(t *testing.T) {
	f := newFixture(t, "both", "both", "tcp")
	f.startDiscovery(1, -1)
	a, h, owner := f.nodes[0], f.nodes[1], f.nodes[2]
	_, err := a.ConnectEndpoint(t.Context(), f.cfg.Members[1].Endpoints[1])
	require.NoError(t, err)
	dst := owner.Addresses().IPv4
	port, err := a.OpenIPPort(IPPortOptions{Deliver: func(PeerID, []byte) {}})
	require.NoError(t, err)
	packet := testIPv4(a.Addresses().IPv4, dst, "offline")
	for range 3 {
		require.NoError(t, port.WriteIP(PeerID{}, packet))
		require.Eventually(t, func() bool { return port.Stats().Queued == 0 }, time.Second, time.Millisecond)
	}
	require.ErrorIs(t, port.WriteIP(PeerID{}, packet), ErrPeerUnavailable)
	require.Equal(t, "no verified answer", a.InspectDestination(dst).LastLookupFailure)
	h.mu.Lock()
	count := len(h.recentLookups)
	h.mu.Unlock()
	require.Equal(t, 3, count)
	require.Zero(t, a.ControlStatus().LookupTimeouts)
	publishIntroduction(t, owner, h, owner.localIntroduction(owner.policy.Load()).introduction)
	hits, err := a.ResolveIP(t.Context(), dst)
	require.NoError(t, err)
	require.Equal(t, owner.id, hits[0].Peer)
	require.Empty(t, a.InspectDestination(dst).LastLookupFailure)
	require.NoError(t, port.WriteIP(PeerID{}, packet))
}

func TestIntroductionRefreshAfterClockCorrection(t *testing.T) {
	f := newFixture(t, "")
	f.start()
	n := f.nodes[0]
	p := n.policy.Load()
	old := n.localIntroduction(p)
	for _, offset := range []time.Duration{time.Hour, -time.Hour} {
		n.introMu.Lock()
		n.introCache.Expires = time.Now().Add(offset).UTC()
		n.introMu.Unlock()
		fresh := n.localIntroduction(p)
		require.Greater(t, fresh.Revision, old.Revision)
		_, record, err := n.verifyIntroduction(t.Context(), p, cms.Object{DER: fresh.record}, nil)
		require.NoError(t, err)
		require.Equal(t, fresh.Revision, record.Revision)
		old = fresh
	}
}

func TestColdPrimaryDiscovery(t *testing.T) {
	f := newFixture(t, "tcp", "tcp", "tcp")
	f.startDiscovery(1, -1, 1)
	client, server := f.nodes[0], f.nodes[2]
	// A full neighbor budget at the hub still leaves room for the client's first lookup.
	hub := f.nodes[1]
	now := time.Now()
	for i := range maxRecentQueries / 2 {
		require.True(t, hub.admitLookup(server.ID(), queryKey{server.ID(), [queryIDSize]byte{byte(i), byte(i >> 8)}}, now))
	}
	require.False(t, hub.admitLookup(server.ID(), queryKey{server.ID(), [queryIDSize]byte{0xff, 0xff}}, now))
	require.False(t, hub.admitLookup(client.ID(), queryKey{server.ID(), [queryIDSize]byte{}}, now))
	require.EqualValues(t, 1, hub.ControlStatus().LookupLimitDrops)
	dst := server.Addresses().IPv4
	_, known := client.LookupPeer(dst)
	require.False(t, known)
	require.NoError(t, client.ConnectPeer(t.Context(), dst))
	id, known := client.LookupPeer(server.Addresses().IPv6)
	require.True(t, known)
	require.Equal(t, server.ID(), id)
}

func TestClosePortDuringPrimaryDiscovery(t *testing.T) {
	f := newFixture(t, "tcp", "tcp", "tcp")
	leaf := f.cfg.Members[2].ID
	entered, release := make(chan struct{}), make(chan struct{})
	var paused atomic.Bool
	f.opts[0].Auth.CheckChain = func(ctx context.Context, c ChainCheck) (time.Time, error) {
		if c.Member == leaf && c.Purpose == ClusterGrant && paused.CompareAndSwap(false, true) {
			close(entered)
			select {
			case <-ctx.Done():
				return time.Time{}, ctx.Err()
			case <-release:
			}
		}
		return time.Time{}, nil
	}
	f.startDiscovery(1, -1, 1)
	client, server := f.nodes[0], f.nodes[2]
	dst := server.Addresses().IPv4
	in := make(chan string, 4)
	_, err := server.OpenIPPort(IPPortOptions{Deliver: func(_ PeerID, b []byte) { in <- string(b[20:]) }})
	require.NoError(t, err)
	port, err := client.OpenIPPort(IPPortOptions{Deliver: func(PeerID, []byte) {}})
	require.NoError(t, err)
	first := testIPv4(client.Addresses().IPv4, dst, "before detach")
	require.NoError(t, port.WriteIP(PeerID{}, first))
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("discovery did not reach verification")
	}
	for i := 1; i < maxDiscoveryQueue; i++ {
		require.NoError(t, port.WriteIP(PeerID{}, first))
	}
	require.ErrorIs(t, port.WriteIP(PeerID{}, first), ErrQueueFull)
	stats := port.Stats()
	require.Equal(t, maxDiscoveryQueue, stats.Queued)
	require.EqualValues(t, 1, stats.RejectedOutbound)
	require.EqualValues(t, 1, stats.DiscoveryQueueDrops)
	require.Zero(t, stats.PeerQueueDrops)
	port.Close()
	require.Zero(t, port.Stats().Queued)
	close(release)
	next, err := client.OpenIPPort(IPPortOptions{Deliver: func(PeerID, []byte) {}})
	require.NoError(t, err)
	require.NoError(t, next.WriteIP(PeerID{}, testIPv4(client.Addresses().IPv4, dst, "after detach")))
	select {
	case got := <-in:
		require.Equal(t, "after detach", got)
	case <-time.After(5 * time.Second):
		t.Fatal("first packet after reattachment did not arrive")
	}
}

func TestPinnedContactChecksPeerBeforeDisclosure(t *testing.T) {
	f := newFixture(t, "tcp", "tcp", "tcp")
	f.opts[0].Auth.TrustedEntrypoints = []PeerID{f.cfg.Members[1].ID, f.cfg.Members[2].ID}
	f.startDiscovery()
	client, server := f.nodes[0], f.nodes[1]
	ep := f.cfg.Members[1].Endpoints[0]
	require.ErrorIs(t, client.ConnectPeerEndpoint(t.Context(), f.nodes[2].ID(), ep), ErrPathPolicy)
	require.Empty(t, server.Paths())
	require.NoError(t, client.ConnectPeerEndpoint(t.Context(), server.ID(), ep))
}

func TestForwardedLookupAuthentication(t *testing.T) {
	f := newFixture(t, "tcp", "tcp", "tcp")
	f.start()
	origin, hop, owner := f.nodes[0], f.nodes[1], f.nodes[2]
	require.NoError(t, owner.ConnectPeerID(t.Context(), hop.ID()))
	leg := owner.preferredSession(hop.ID(), true)
	require.NotNil(t, leg)
	intro := origin.localIntroduction(origin.policy.Load())
	q, err := origin.newLookupQuery(&intro, lookupQuery{IP: owner.Addresses().IPv4})
	require.NoError(t, err)
	q.Visited = append(q.Visited, hop.ID())
	q.wire.Visited = appendPath(nil, q.Visited)
	q.wire.BudgetNanos = int64(time.Second)
	record := intro.record
	digest := q.digest(origin.clusterFingerprint, record)
	message := append([]byte("waysplice-mesh/1 lookup\x00"), digest[:]...)
	require.NoError(t, origin.cred.Load().cmsSigner.Leaf.CheckSignature(x509.PureEd25519, message, q.wire.Signature))
	ask := func(w protocol.Lookup) []byte {
		body, err := w.MarshalVT()
		require.NoError(t, err)
		var out bytes.Buffer
		owner.handleLookup(leg, &out, body)
		return out.Bytes()
	}
	for _, change := range []func(*protocol.Query){
		func(r *protocol.Query) { r.Id[0] ^= 1 },
		func(r *protocol.Query) { r.Kind = protocol.Query_IPV6; r.Target = owner.Addresses().IPv6.AsSlice() },
		func(r *protocol.Query) { r.Kind = protocol.Query_PEER; r.Target = owner.id[:] },
		func(r *protocol.Query) { r.Expires-- },
	} {
		var target protocol.Query
		require.NoError(t, target.UnmarshalVT(q.wire.Query))
		change(&target)
		w := *q.wire
		w.Query, err = target.MarshalVT()
		require.NoError(t, err)
		require.Empty(t, ask(w))
	}
	for _, change := range []func(*protocol.Lookup){
		func(w *protocol.Lookup) { w.Signature = nil },
		func(w *protocol.Lookup) { w.Query = append(bytes.Clone(w.Query), 0x88, 0x01, 42) },
		func(w *protocol.Lookup) { w.Origin = q.local.direct },
		func(w *protocol.Lookup) { w.Visited = hop.id[:] },
		func(w *protocol.Lookup) { w.Visited = appendPath(nil, []PeerID{origin.id, hop.id, hop.id}) },
		func(w *protocol.Lookup) {
			w.Origin = hop.localIntroduction(hop.policy.Load()).wire.forward
			w.Visited = hop.id[:]
		},
	} {
		w := *q.wire
		change(&w)
		require.Empty(t, ask(w))
	}
	for _, duration := range []time.Duration{-time.Second, 2*queryLifetime - introductionRefreshLead} {
		var target protocol.Query
		require.NoError(t, target.UnmarshalVT(q.wire.Query))
		target.Expires = time.Now().Add(duration).UnixNano()
		stale := q
		w := *q.wire
		stale.wire = &w
		w.Query, err = target.MarshalVT()
		require.NoError(t, err)
		w.Signature, err = pki.SignLookup(origin.cred.Load().Node.PrivateKey.(crypto.Signer), stale.digest(origin.clusterFingerprint, record))
		require.NoError(t, err)
		require.Empty(t, ask(w))
	}
	require.EqualValues(t, 2, owner.ControlStatus().DiscoveryTimeDrops)
	require.NotEmpty(t, ask(*q.wire))
	q.wire.BudgetNanos /= 2
	require.Empty(t, ask(*q.wire))
}

func TestForwardedLookupPreservesSignedFields(t *testing.T) {
	f := newFixture(t, "tcp", "tcp", "tcp", "tcp", "tcp")
	for i := range f.opts {
		f.opts[i].MaintenanceInterval = time.Hour
		f.opts[i].DialTimeout = 3 * time.Second
	}
	// The first relay fans out to a second relay and a dead end.
	f.startDiscovery(1, 2, 3, -1, 1)
	origin, relay, target := f.nodes[0], f.nodes[1], f.nodes[3]
	s := origin.preferredSession(relay.ID(), true)
	require.NotNil(t, s)
	cred := origin.cred.Load()
	intro := origin.localIntroduction(origin.policy.Load())
	intro.Revision++
	body, err := intro.marshalBody()
	require.NoError(t, err)
	// Leading unknown fields would change position on re-encoding.
	unknown := []byte{0x88, 0x01, 42}
	intro.record, err = pki.SignObject(origin.Cluster().Network(), "introduction", append(bytes.Clone(unknown), body...), cred.cmsSigner)
	require.NoError(t, err)
	intro.wire, err = origin.introductionEncodings(cms.Object{DER: intro.record}, cred)
	require.NoError(t, err)
	q, err := origin.newLookupQuery(&intro, lookupQuery{Target: &target.id})
	require.NoError(t, err)
	q.wire.Query = append(bytes.Clone(unknown), q.wire.Query...)
	q.wire.Signature, err = pki.SignLookup(cred.cmsSigner.PrivateKey.(crypto.Signer), q.digest(origin.clusterFingerprint, intro.record))
	require.NoError(t, err)
	q.wire.Origin = intro.wire.forSession(s)
	q.wire.BudgetNanos = int64(2 * time.Second)
	response, err := s.request(t.Context(), protocol.Op_LOOKUP, q.wire, protocol.MaxControlFrame)
	require.NoError(t, err)
	var reply protocol.LookupReply
	require.NoError(t, reply.UnmarshalVT(response))
	record, err := s.restoreIntroduction(reply.Record)
	require.NoError(t, err)
	id, ok := origin.learnLookupReply(t.Context(), &q, &lookupReply{object: record, wire: reply})
	require.True(t, ok)
	require.Equal(t, target.id, id)
	target.mu.Lock()
	cached := target.introductions.byPeer[origin.id]
	target.mu.Unlock()
	require.Equal(t, intro.record, cached.record)
}
