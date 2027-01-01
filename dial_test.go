package waysplice

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"gopkg.d7z.net/waysplice/pki"

	"github.com/stretchr/testify/require"
)

type deadlineFailConn struct {
	net.Conn
	onClear bool
}

func (c deadlineFailConn) SetDeadline(t time.Time) error {
	if t.IsZero() == c.onClear {
		return errors.ErrUnsupported
	}
	return c.Conn.SetDeadline(t)
}

func TestConnectEndpointRequiresTCPDeadlines(t *testing.T) {
	for name, onClear := range map[string]bool{"set": false, "clear": true} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, "", "tcp")
			f.opts[0].Transport.DialTCP = func(ctx context.Context, network, address string) (net.Conn, error) {
				c, err := (&net.Dialer{}).DialContext(ctx, network, address)
				if err != nil {
					return nil, err
				}
				return deadlineFailConn{c, onClear}, nil
			}
			f.start()
			n := f.nodes[0]
			_, err := n.ConnectEndpoint(t.Context(), f.cfg.Members[1].Endpoints[0])
			require.ErrorIs(t, err, errors.ErrUnsupported)
			require.Empty(t, n.Paths())
		})
	}
}

func TestConnectPeerAfterSuccessfulPathIsWithdrawn(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t, "", "")
		f.cfg.Members[1].Endpoints = []Endpoint{{Network: "tcp", Address: netip.MustParseAddrPort("127.0.0.1:4242")}}
		refused := errors.New("replacement dial refused")
		release := make(chan struct{})
		var dials atomic.Int32
		f.opts[0].Transport.DialTCP = func(context.Context, string, string) (net.Conn, error) {
			dials.Add(1)
			<-release
			return nil, refused
		}
		f.start()
		a, peer := f.nodes[0], f.cfg.Members[1]

		// The registered path has been withdrawn, but its dial has yet to
		// report completion. Both address families join that same attempt.
		old := &peerAttempt{changed: make(chan struct{})}
		a.mu.Lock()
		a.attempts[peer.ID] = old
		a.mu.Unlock()
		done := make(chan error, 2)
		for _, addr := range []netip.Addr{peer.IPv4, peer.IPv6} {
			go func() { done <- a.ConnectPeer(t.Context(), addr) }()
		}
		synctest.Wait()
		a.mu.Lock()
		delete(a.attempts, peer.ID)
		close(old.changed)
		old.changed = nil
		a.mu.Unlock()

		synctest.Wait()
		close(release)
		for range 2 {
			require.ErrorIs(t, <-done, refused)
		}
		require.EqualValues(t, 1, dials.Load())
	})
}

func TestGatewayDialCooldown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t, "", "", "")
		network := netip.MustParsePrefix("172.30.0.0/24")
		f.cfg.Automatic = true
		f.cfg.AcceptRoutes = ImportedRoutes{{Prefix: network}}
		gateway := &f.cfg.Members[1]
		gateway.Endpoints = []Endpoint{{"tcp", netip.MustParseAddrPort("192.0.2.1:4242")}}
		gateway.RoutedPrefixes = []netip.Prefix{network}
		scope := pki.Scope{RoutedPrefixes: gateway.RoutedPrefixes}
		f.opts[1].Auth.Certificates = f.issue(gateway.IPv4, scope)
		f.opts[2].Auth.Certificates = f.opts[1].Auth.Certificates
		release := make(chan struct{})
		defer close(release)
		f.opts[0].Transport.DialTCP = func(context.Context, string, string) (net.Conn, error) {
			<-release
			return nil, net.ErrClosed
		}
		f.start()
		a, old, next := f.nodes[0], f.nodes[1], f.nodes[2]
		advertise := func(n *Node) {
			a.receiveHello(&session{n: a, peer: n.id, instance: n.instance}, hello{
				Sequence: 1, Record: n.localIntroduction(n.policy.Load()).wire.forward,
			})
		}
		dst := network.Addr().Next()
		failDuringUpdate := func() PeerID {
			t.Helper()
			done := make(chan error, 1)
			go func() { done <- a.ConnectPeerID(t.Context(), gateway.ID) }()
			synctest.Wait()
			time.Sleep(time.Millisecond)
			advertise(next)
			release <- struct{}{}
			require.ErrorIs(t, <-done, net.ErrClosed)
			_, selected := a.DownstreamGateway(dst)
			return selected
		}

		advertise(old)
		time.Sleep(introductionLifetime - time.Millisecond)
		require.Equal(t, gateway.ID, failDuringUpdate(), "gateway restart")
		require.NoError(t, next.ReloadCertificates(t.Context(), f.issue(gateway.IPv4, scope)))
		require.Equal(t, gateway.ID, failDuringUpdate(), "certificate rotation")
		time.Sleep(introductionLifetime - introductionRefreshLead - time.Millisecond)
		require.Zero(t, failDuringUpdate(), "routine renewal")

		gateway.Endpoints = []Endpoint{{"tcp", netip.MustParseAddrPort("192.0.2.1:4243")}}
		require.NoError(t, a.ApplyTopology(t.Context(), f.cfg))
		_, selected := a.DownstreamGateway(dst)
		require.Equal(t, gateway.ID, selected)
	})
}

func TestDirectProbeAcrossCertificateRotation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t, "", "")
		f.cfg.Members[1].Endpoints = []Endpoint{{"tcp", netip.MustParseAddrPort("192.0.2.1:4242")}}
		release := make(chan struct{})
		f.opts[0].Transport.DialTCP = func(ctx context.Context, _, _ string) (net.Conn, error) {
			select {
			case <-release:
			case <-ctx.Done():
			}
			return nil, net.ErrClosed
		}
		f.start()
		a, b := f.nodes[0], f.nodes[1]
		connectPipe(t, a, b)
		synctest.Wait()
		go a.probeDirect(a.ctx, b.id, alternateDirect)
		synctest.Wait()
		require.NoError(t, b.ReloadCertificates(t.Context(), f.issue(b.Addresses().IPv4, pki.Scope{})))
		b.exchangeHello(b.preferredSession(a.id, true))
		close(release)
		synctest.Wait()

		require.EqualValues(t, 1, a.ControlStatus().DialFailures)
		a.probeDirect(a.ctx, b.id, alternateDirect)
		require.EqualValues(t, 2, a.ControlStatus().DialFailures)
		a.probeDirect(a.ctx, b.id, alternateDirect)
		require.EqualValues(t, 2, a.ControlStatus().DialFailures)
	})
}

type delayedAdmissionConn struct {
	net.Conn
	ready <-chan struct{}
}

func (c delayedAdmissionConn) SetDeadline(t time.Time) error {
	if t.IsZero() {
		<-c.ready
	}
	return c.Conn.SetDeadline(t)
}

func TestCrossedPeerDials(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t, "", "")
		var started sync.WaitGroup
		started.Add(2)
		ready := []chan struct{}{make(chan struct{}), make(chan struct{})}
		accepted := make(chan error, 2)
		for i := range f.opts {
			f.cfg.Members[i].Endpoints = []Endpoint{{"tcp", netip.MustParseAddrPort("192.0.2.1:4242")}}
			f.opts[i].Transport.DialTCP = func(context.Context, string, string) (net.Conn, error) {
				started.Done()
				started.Wait()
				a, b := net.Pipe()
				remote := f.nodes[1-i]
				go func() {
					_, err := remote.attachTLS(remote.ctx, b, f.nodes[i].id, nil, false, nil, netip.AddrPort{})
					accepted <- err
				}()
				return delayedAdmissionConn{a, ready[i]}, nil
			}
		}
		f.start()
		done := make(chan error, 2)
		for i, n := range f.nodes {
			go func() { done <- n.ConnectPeerID(t.Context(), f.nodes[1-i].id) }()
		}
		// Hold both outgoing handshakes past the staggered dial timer.
		advanceProbes(f.opts[0].DialTimeout / 4)
		acceptErr := errors.Join(<-accepted, <-accepted)
		// Let one peer send its first stream before the other finishes admission.
		for _, ch := range ready {
			close(ch)
			synctest.Wait()
		}
		require.NoError(t, acceptErr)
		for range 2 {
			require.NoError(t, <-done)
		}
		for i, n := range f.nodes {
			require.Len(t, n.Paths(), 2)
			s := n.preferredSession(f.nodes[1-i].id, false)
			require.NotNil(t, s)
			require.True(t, n.pingSession(s, time.Second))
		}
	})
}

func TestChaosCrossedStaticDials(t *testing.T) {
	f := newFixture(t, "tcp", "tcp")
	for i := range f.opts {
		f.opts[i].MaintenanceInterval = time.Hour
		f.opts[i].Probe.Interval = 40 * time.Millisecond
		f.opts[i].Auth.TrustedEndpoints = f.cfg.Members[1-i].Endpoints
		f.opts[i].Topology = Topology{Automatic: true, Members: []Member{f.cfg.Members[i]}}
	}
	f.start()
	a, b := f.nodes[0], f.nodes[1]
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	done := make(chan error, 2)
	for i, n := range f.nodes {
		go func() {
			_, err := n.ConnectEndpoint(ctx, f.cfg.Members[1-i].Endpoints[0])
			done <- err
		}()
	}
	for range 2 {
		require.NoError(t, <-done)
	}
	require.Eventually(t, func() bool {
		return len(a.Paths()) == 2 && len(b.Paths()) == 2
	}, time.Second, time.Millisecond)

	setMode := func(mode PathMode) {
		t.Helper()
		require.NoError(t, a.ApplyPathPolicy(PathPolicy{Peers: map[netip.Addr]PathMode{b.Addresses().IPv6: mode}}))
	}
	setMode(PreferStatic)
	require.Eventually(t, func() bool {
		out, _ := a.PreferredPath(b.id)
		in, _ := b.PreferredPath(a.id)
		return out.Outgoing && out.Preference == "static" && !in.Outgoing && in.Preference == "peer"
	}, 3*time.Second, 5*time.Millisecond)
	require.NoError(t, b.SetPeerPathPolicy(a.id, DirectOnly))
	for _, path := range b.Paths() {
		require.Empty(t, path.Preference)
	}
	require.NoError(t, b.SetPeerPathPolicy(a.id, Auto))
	for _, step := range []struct {
		mode PathMode
		want string
	}{{Auto, ""}, {PreferStatic, "peer"}, {Auto, ""}} {
		setMode(step.mode)
		require.Eventually(t, func() bool {
			for _, path := range b.Paths() {
				if !path.Outgoing {
					return path.Preference == step.want
				}
			}
			return false
		}, time.Second, 5*time.Millisecond)
	}
	setMode(StaticOnly)
	require.Len(t, a.Paths(), 1)
	require.True(t, a.Paths()[0].Outgoing)
	require.Eventually(t, func() bool { return len(b.Paths()) == 1 }, time.Second, time.Millisecond)
	_, err := b.ConnectEndpoint(ctx, f.cfg.Members[0].Endpoints[0])
	require.Error(t, err)
	require.NoError(t, b.ConnectPeerID(ctx, a.id))
	require.NoError(t, b.SetPeerPathPolicy(a.id, StaticOnly))
	require.Empty(t, b.Paths())
}

func TestStaticEntryAtCapacity(t *testing.T) {
	p := newTestPaths(t, "tcp", "tcp")
	primary, standby := p.sessions[0], p.sessions[1]
	n, peer := primary.n, primary.peer
	primary.outgoing, primary.endpoint = true, netip.MustParseAddrPort("192.0.2.1:443")
	standby.outgoing, standby.endpoint = true, netip.MustParseAddrPort("192.0.2.2:443")
	entry := Endpoint{"tcp", netip.MustParseAddrPort("192.0.2.3:443")}
	n.staticEndpoints = map[Endpoint]bool{{"tcp", standby.endpoint}: true, entry: true}
	n.peerPathOverrides[peer] = PreferStatic
	next := &session{n: n, peer: peer, kind: entry.Network, outgoing: true, endpoint: entry.Address}

	require.False(t, n.EndpointDialNeeded(peer, entry))
	_, _, err := p.matchSessionLocked(next)
	require.ErrorIs(t, err, ErrQueueFull)
	standby.degradeIPLocked(p, time.Now(), "delivery")
	require.True(t, n.EndpointDialNeeded(peer, entry))
	_, replaced, err := p.matchSessionLocked(next)
	require.NoError(t, err)
	require.Same(t, standby, replaced)
}

func TestStaticEntryReconnect(t *testing.T) {
	f := newFixture(t, "", "tcp")
	entry := Endpoint{"tcp", netip.MustParseAddrPort("192.0.2.10:443")}
	first := Endpoint{"tcp", netip.MustParseAddrPort("192.0.2.11:443")}
	second := Endpoint{"tcp", netip.MustParseAddrPort("192.0.2.12:443")}
	f.opts[0].Auth.TrustedEndpoints = []Endpoint{entry}
	f.opts[0].PathPolicy.Peers = map[netip.Addr]PathMode{f.ips[1]: PreferStatic}
	var offline atomic.Bool
	offline.Store(true)
	f.opts[0].Transport.DialTCP = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr == entry.Address.String() && offline.Load() {
			return nil, errors.New("entry offline")
		}
		return (&net.Dialer{}).DialContext(ctx, network, f.cfg.Members[1].Endpoints[0].Address.String())
	}
	for i := range f.opts {
		f.opts[i].MaintenanceInterval = time.Hour
		f.opts[i].Probe.Interval = 50 * time.Millisecond
	}
	f.start()
	a, b := f.nodes[0], f.nodes[1]
	ctx := t.Context()
	require.NoError(t, a.ConnectPeerEndpoint(ctx, b.id, first))
	primary := a.preferredSession(b.id, false)
	waitForSession(t, b, a.id)
	require.NoError(t, a.ConnectPeerEndpoint(ctx, b.id, second))
	require.Eventually(t, func() bool { return len(b.Paths()) == 2 }, time.Second, time.Millisecond)
	require.True(t, a.EndpointDialNeeded(b.id, entry))
	_, err := a.ConnectEndpoint(ctx, entry)
	require.Error(t, err)
	require.Len(t, a.Paths(), 2)
	require.Same(t, primary, a.preferredSession(b.id, false))

	offline.Store(false)
	id, err := a.ConnectEndpoint(ctx, entry)
	require.NoError(t, err)
	require.Equal(t, b.id, id)
	require.Len(t, a.Paths(), 2)
	require.NoError(t, a.checkSession(primary))
	require.False(t, a.EndpointDialNeeded(b.id, entry))
	require.Eventually(t, func() bool {
		path, ok := a.PreferredPath(b.id)
		return ok && path.Preference == "static" && path.Endpoint == f.cfg.Members[1].Endpoints[0].Address
	}, 2*time.Second, 5*time.Millisecond)
	require.NoError(t, a.SetPeerPathPolicy(b.id, StaticOnly))
	require.Len(t, a.Paths(), 1)
	require.Equal(t, "static", a.Paths()[0].Preference)
	require.ErrorIs(t, a.ConnectPeerEndpoint(ctx, b.id, first), ErrPathPolicy)
	_, err = a.ConnectEndpoint(ctx, f.cfg.Members[1].Endpoints[0])
	require.ErrorIs(t, err, ErrPathPolicy)
}

func TestRelayStartsWhileDirectCandidatesRemain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t, "", "", "")
		f.cfg.Automatic = true
		f.cfg.Members[1].Transit = true
		for port := uint16(4242); port < 4246; port++ {
			ep := Endpoint{"tcp", netip.AddrPortFrom(netip.MustParseAddr("192.0.2.3"), port)}
			f.cfg.Members[2].Endpoints = append(f.cfg.Members[2].Endpoints, ep)
		}
		f.opts[0].DialTimeout = time.Second
		var active atomic.Int32
		f.opts[0].Transport.DialTCP = func(ctx context.Context, _, _ string) (net.Conn, error) {
			active.Add(1)
			defer active.Add(-1)
			<-ctx.Done()
			return nil, ctx.Err()
		}
		f.start()
		a, relay, b := f.nodes[0], f.nodes[1], f.nodes[2]
		connectPipe(t, a, relay)
		connectPipe(t, relay, b)
		start := time.Now()
		done := make(chan error, 1)
		go func() { done <- a.ConnectPeerID(t.Context(), b.id) }()
		synctest.Wait()
		require.EqualValues(t, 1, active.Load())
		time.Sleep(500 * time.Millisecond)
		synctest.Wait()
		require.EqualValues(t, 2, active.Load())
		require.NoError(t, <-done)
		require.Equal(t, time.Second, time.Since(start))
		synctest.Wait()
		require.Zero(t, active.Load())
		path, ok := a.PreferredPath(b.id)
		require.True(t, ok)
		require.Equal(t, []PeerID{a.id, relay.id, b.id}, path.Circuit)
	})
}

func TestGroupSendUsesInboundPathWhileWaitingForDialSlot(t *testing.T) {
	f := newFixture(t, "tcp", "tcp")
	f.cfg.EnableBroadcast = true
	f.start()
	a, b := f.nodes[0], f.nodes[1]
	for range cap(a.sharedAddressDialSlots) {
		a.sharedAddressDialSlots <- struct{}{}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	received := make(chan []byte, 1)
	_, err := b.OpenIPPort(IPPortOptions{Deliver: func(_ PeerID, pkt []byte) { received <- pkt }})
	require.NoError(t, err)
	out, err := a.OpenIPPort(IPPortOptions{Deliver: func(PeerID, []byte) {}})
	require.NoError(t, err)
	pkt := testIPv4(a.Addresses().IPv4, limitedBroadcast, "inbound path")
	require.NoError(t, out.WriteIP(PeerID{}, pkt))
	require.Eventually(t, func() bool {
		a.mu.Lock()
		defer a.mu.Unlock()
		return a.pathRegistered != nil
	}, time.Second, time.Millisecond)
	require.NoError(t, b.ConnectPeerID(ctx, a.id))
	select {
	case got := <-received:
		require.Equal(t, pkt, got)
	case <-ctx.Done():
		t.Fatal("queued broadcast missed the inbound connection")
	}
	require.Len(t, a.sharedAddressDialSlots, cap(a.sharedAddressDialSlots))
}

func TestPeerPolicyChangeDuringDirectDial(t *testing.T) {
	for name, mode := range map[string]PathMode{"allow relay": Auto, "block peer": Blocked} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, "tcp", "tcp", "tcp")
			f.link(0, 1)
			f.link(1, 2)
			f.cfg.Members[1].Transit = true
			for i := range f.opts {
				f.opts[i].MaintenanceInterval = time.Hour
			}
			f.opts[0].DialTimeout = 4 * time.Second
			target := f.cfg.Members[2].Endpoints[0].Address.String()
			entered, release := make(chan struct{}), make(chan struct{})
			f.opts[0].Transport.DialTCP = func(ctx context.Context, network, address string) (net.Conn, error) {
				if address != target {
					return (&net.Dialer{}).DialContext(ctx, network, address)
				}
				close(entered)
				select {
				case <-ctx.Done():
					return nil, ctx.Err()
				case <-release:
					return nil, errors.New("direct route unavailable")
				}
			}
			f.start()
			a, r, b := f.nodes[0], f.nodes[1], f.nodes[2]
			ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
			defer cancel()
			require.NoError(t, a.ConnectPeerID(ctx, r.id))
			require.NoError(t, r.ConnectPeerID(ctx, b.id))
			require.NoError(t, a.SetPeerPathPolicy(b.id, DirectOnly))
			result := make(chan error, 1)
			go func() { result <- a.ConnectPeerID(ctx, b.id) }()
			select {
			case <-entered:
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			require.NoError(t, a.SetPeerPathPolicy(b.id, mode))
			close(release)
			err := <-result
			path, ok := a.PreferredPath(b.id)
			if mode == Blocked {
				require.ErrorIs(t, err, ErrPathPolicy)
				require.False(t, ok)
			} else {
				require.NoError(t, err)
				require.True(t, ok)
				require.Equal(t, []PeerID{a.id, r.id, b.id}, path.Circuit)
			}
		})
	}
}

func TestConnectEndpointTrustAndRestrictions(t *testing.T) {
	for _, policy := range []string{"trust", "restricted"} {
		t.Run(policy, func(t *testing.T) {
			f := newFixture(t, "", "tcp")
			if policy == "trust" {
				f.opts[0] = newFixture(t, "").opts[0]
			} else {
				f.cfg.Members[1].Restricted = true
			}
			f.opts[0].Auth.TrustedEntrypoints = []PeerID{f.cfg.Members[1].ID}
			f.startDiscovery()
			_, err := f.nodes[0].ConnectEndpoint(t.Context(), f.cfg.Members[1].Endpoints[0])
			require.Error(t, err)
			require.Empty(t, f.nodes[1].Paths())
		})
	}
}

func TestOutboundEndpointPolicyWithRelay(t *testing.T) {
	f := newFixture(t, "both", "tcp", "both")
	f.link(0, 1)
	f.link(1, 2)
	f.cfg.Members[1].Transit = true
	target := f.cfg.Members[2]
	denied := target.Endpoints[0].Address // TCP and QUIC share the port.
	relayAddr := f.cfg.Members[1].Endpoints[0].Address
	var allowTCP atomic.Bool
	var deniedTCP atomic.Int32
	f.opts[0].Transport.DialTCP = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr == denied.String() && !allowTCP.Load() {
			deniedTCP.Add(1)
		}
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	for i := range f.opts {
		f.opts[i].MaintenanceInterval = time.Hour
	}
	f.opts[0].Transport.AllowOutboundEndpoint = func(e Endpoint) bool {
		return e.Address != denied || e.Network == "tcp" && allowTCP.Load()
	}
	f.opts[2].Transport.AllowOutboundEndpoint = func(e Endpoint) bool { return e.Address == relayAddr }
	f.start()
	a, relay, b := f.nodes[0], f.nodes[1], f.nodes[2]
	for _, ep := range target.Endpoints {
		_, err := a.ConnectEndpoint(t.Context(), ep)
		require.ErrorIs(t, err, ErrPathPolicy)
	}
	for _, n := range []*Node{a, b} {
		require.NoError(t, n.ConnectPeerID(t.Context(), relay.ID()))
	}
	require.Eventually(t, func() bool {
		_, left := relay.PreferredPath(a.ID())
		_, right := relay.PreferredPath(b.ID())
		return left && right
	}, 3*time.Second, time.Millisecond)
	matches, err := a.ResolveIP(t.Context(), b.Addresses().IPv4)
	require.NoError(t, err)
	require.Contains(t, matches[0].Endpoints, target.Endpoints[0])
	require.NoError(t, a.ConnectPeerID(t.Context(), b.ID()))
	path, ok := a.PreferredPath(b.ID())
	require.True(t, ok)
	require.Equal(t, "relay", path.Transport)

	// In one canary round, skip the denied UDP endpoint and dial the newly allowed TCP endpoint.
	b.mu.Lock()
	before := len(b.recentLookups)
	b.mu.Unlock()
	allowTCP.Store(true)
	a.probeAlternatePaths(t.Context(), b.ID())
	b.mu.Lock()
	after := len(b.recentLookups)
	b.mu.Unlock()
	require.Equal(t, before, after)
	require.True(t, slices.ContainsFunc(a.Paths(), func(p PathStatus) bool { return p.Peer == b.ID() && p.Transport == "tcp" }))
	require.Zero(t, deniedTCP.Load())
	require.Zero(t, f.sockets[0].count(denied))
	require.Zero(t, a.ControlStatus().DialFailures)
}

func TestConnectEndpointRecoveryAfterUDPBlackout(t *testing.T) {
	f := newFixture(t, "udp", "udp")
	for i := range f.opts {
		f.opts[i].MaintenanceInterval = 40 * time.Millisecond
		f.opts[i].DialTimeout = 180 * time.Millisecond
	}
	f.startDiscovery(1, -1)
	a, b := f.nodes[0], f.nodes[1]
	ep := f.cfg.Members[1].Endpoints[0]
	f.sockets[0].drop.Store(true)
	require.Eventually(t, func() bool { return len(a.Paths()) == 0 && len(b.Paths()) == 0 }, 4*time.Second, 10*time.Millisecond)
	_, err := a.ConnectEndpoint(t.Context(), ep)
	require.ErrorContains(t, err, ep.Address.String())
	var timeout net.Error
	require.ErrorAs(t, err, &timeout)
	require.True(t, timeout.Timeout())
	f.sockets[0].drop.Store(false)
	id, err := a.ConnectEndpoint(t.Context(), ep)
	require.NoError(t, err)
	require.Equal(t, b.ID(), id)
	got, err := a.ResolveIP(t.Context(), b.Addresses().IPv6)
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.Equal(t, id, got[0].Peer)

	reply := make(chan string, 1)
	_, err = a.OpenIPPort(IPPortOptions{Deliver: func(_ PeerID, pkt []byte) { reply <- string(pkt[20:]) }})
	require.NoError(t, err)
	port, err := b.OpenIPPort(IPPortOptions{Deliver: func(PeerID, []byte) {}})
	require.NoError(t, err)
	// ConnectEndpoint returns when A registers its path. B registers independently.
	require.Eventually(t, func() bool {
		path, ok := b.PreferredPath(a.ID())
		return ok && path.Transport == "udp"
	}, 3*time.Second, time.Millisecond, "B did not register the recovered UDP path to A")
	require.NoError(t, port.WriteIP(a.ID(), testIPv4(b.Addresses().IPv4, a.Addresses().IPv4, "after recovery")))
	select {
	case msg := <-reply:
		require.Equal(t, "after recovery", msg)
	case <-time.After(time.Second):
		t.Fatal("missing packet on recovered path")
	}
}

func TestConnectEndpointSharesDial(t *testing.T) {
	for _, action := range []string{"complete", "upstream", "close"} {
		t.Run(action, func(t *testing.T) {
			f := newFixture(t, "", "tcp")
			entered, release := make(chan struct{}, 1), make(chan struct{})
			var dials atomic.Int32
			f.opts[0].DialTimeout = 3 * time.Second
			f.opts[0].Transport.DialTCP = func(ctx context.Context, network, address string) (net.Conn, error) {
				dials.Add(1)
				select {
				case entered <- struct{}{}:
				default:
				}
				select {
				case <-ctx.Done():
					return nil, ctx.Err()
				case <-release:
					return (&net.Dialer{}).DialContext(ctx, network, address)
				}
			}
			hub := f.cfg.Members[1]
			if action == "upstream" {
				f.opts[0].UpstreamPeer = hub.ID
				f.opts[0].Auth.TrustedEndpoints = hub.Endpoints
			} else {
				f.opts[0].Auth.TrustedEntrypoints = []PeerID{hub.ID}
			}
			f.startDiscovery()
			a, b := f.nodes[0], f.nodes[1]
			ep := hub.Endpoints[0]
			waiter, cancel := context.WithCancel(t.Context())
			defer cancel()
			canceled, stop := context.WithCancel(t.Context())
			stop()
			_, err := a.ConnectEndpoint(canceled, ep)
			require.ErrorIs(t, err, context.Canceled)
			require.Zero(t, dials.Load())

			first := make(chan error, 1)
			go func() { _, err := a.ConnectEndpoint(waiter, ep); first <- err }()
			select {
			case <-entered:
			case <-time.After(time.Second):
				t.Fatal("dial did not start")
			}
			result := make(chan error, 8)
			for i := range cap(result) {
				go func() {
					if action == "upstream" && i%2 == 0 {
						result <- a.ConnectPeerID(t.Context(), b.ID())
						return
					}
					id, err := a.ConnectEndpoint(t.Context(), ep)
					if err == nil && id != b.ID() {
						err = errors.New("unexpected endpoint identity")
					}
					result <- err
				}()
			}
			cancel()
			require.ErrorIs(t, <-first, context.Canceled)
			if action == "close" {
				require.NoError(t, a.Close())
			} else {
				close(release)
			}
			for range cap(result) {
				if action == "close" {
					require.ErrorIs(t, <-result, ErrNodeClosed)
				} else {
					require.NoError(t, <-result)
				}
			}
			require.EqualValues(t, 1, dials.Load())
			if action == "complete" {
				id, err := a.ConnectEndpoint(t.Context(), ep)
				require.NoError(t, err)
				require.Equal(t, b.ID(), id)
				require.Len(t, a.Paths(), 1)
				require.EqualValues(t, 1, dials.Load())
				require.NoError(t, a.SetPeerPathPolicy(id, Blocked))
				_, err = a.ConnectEndpoint(t.Context(), ep)
				require.Error(t, err)
				require.Empty(t, a.Paths())
			}
		})
	}
}

func TestConnectEndpointOutboundTCP(t *testing.T) {
	f := newFixture(t, "", "tcp")
	f.start()
	client := f.nodes[0]
	ep := f.cfg.Members[1].Endpoints[0]
	_, err := client.ConnectEndpoint(t.Context(), Endpoint{})
	require.ErrorContains(t, err, "invalid physical endpoint")
	_, err = client.ConnectEndpoint(t.Context(), Endpoint{"udp", netip.MustParseAddrPort("[::1]:443")})
	require.ErrorIs(t, err, ErrPeerUnavailable)
	require.Contains(t, client.ControlStatus().LastError, "[::1]:443")
	id, err := client.ConnectEndpoint(t.Context(), ep)
	require.NoError(t, err)
	require.Equal(t, f.nodes[1].ID(), id)
}

func TestConnectEndpointRequiresServerAuthorization(t *testing.T) {
	for _, transport := range []string{"udp", "tcp"} {
		t.Run(transport, func(t *testing.T) {
			f := newFixture(t, transport, transport)
			bID := f.cfg.Members[1].ID
			denied := errors.New("server use denied")
			f.opts[0].Auth.CheckChain = func(_ context.Context, c ChainCheck) (time.Time, error) {
				if c.Member == bID && c.Usage == x509.ExtKeyUsageServerAuth {
					return time.Time{}, denied
				}
				return time.Time{}, nil
			}
			f.startDiscovery(-1, 0)
			a := f.nodes[0]
			require.NoError(t, a.ConnectPeerID(t.Context(), bID))
			_, err := a.ConnectEndpoint(t.Context(), f.cfg.Members[1].Endpoints[0])
			require.ErrorIs(t, err, denied)
		})
	}
}

func TestConfiguredPhysicalEndpoints(t *testing.T) {
	f := newFixture(t, "", "")
	f.start()
	for _, tc := range []struct {
		address  string
		physical bool
	}{
		{"10.13.0.2:443", false},
		{"[fd42::c8]:443", false},
		{"[fd42::2%eth0]:443", false},
		{"255.255.255.255:443", false},
		{"127.0.0.1:443", true},
		{"192.168.1.2:443", true},
		{"[fe80::2%eth0]:443", true},
	} {
		t.Run(tc.address, func(t *testing.T) {
			ep := Endpoint{"tcp", netip.MustParseAddrPort(tc.address)}
			opts := f.opts[0]
			opts.Topology = f.cfg
			opts.Transport.AdvertiseEndpoints = []Endpoint{ep}
			n, advertiseErr := New(t.Context(), opts)
			if n != nil {
				t.Cleanup(func() { n.Close() })
			}
			cfg := f.cfg
			cfg.Members = slices.Clone(cfg.Members)
			cfg.Members[1].Endpoints = []Endpoint{ep}
			topologyErr := f.nodes[0].ApplyTopology(t.Context(), cfg)
			if tc.physical {
				require.NoError(t, advertiseErr)
				require.NoError(t, topologyErr)
				return
			}
			require.ErrorContains(t, advertiseErr, tc.address)
			require.ErrorContains(t, topologyErr, tc.address)
			_, err := f.nodes[0].ConnectEndpoint(t.Context(), ep)
			require.ErrorContains(t, err, "invalid physical endpoint")
		})
	}
}

func TestTrustedEndpointThroughTCPForward(t *testing.T) {
	f := newFixture(t, "", "tcp")
	entry := Endpoint{"tcp", netip.MustParseAddrPort("192.0.2.10:443")}
	f.opts[0].Auth.TrustedEndpoints = []Endpoint{entry}
	f.opts[0].Transport.DialTCP = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, f.cfg.Members[1].Endpoints[0].Address.String())
	}
	f.startDiscovery()
	client := f.nodes[0]
	_, err := client.ConnectEndpoint(t.Context(), f.cfg.Members[1].Endpoints[0])
	require.ErrorIs(t, err, ErrPathPolicy)
	require.ErrorIs(t, client.ConnectPeerEndpoint(t.Context(), f.nodes[1].ID(), entry), ErrPathPolicy)
	id, err := client.ConnectEndpoint(t.Context(), entry)
	require.NoError(t, err)
	require.Equal(t, f.nodes[1].ID(), id)
	require.False(t, client.EndpointDialNeeded(id, entry))
	require.True(t, client.EndpointDialNeeded(id, f.cfg.Members[1].Endpoints[0]))
}
