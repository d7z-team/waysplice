package waysplice

import (
	"context"
	"io"
	"net/netip"
	"runtime"
	"testing"
	"time"

	"gopkg.d7z.net/waysplice/internal/protocol"
	"gopkg.d7z.net/waysplice/pki"

	"github.com/stretchr/testify/require"
)

func TestStreamCheckEvidence(t *testing.T) {
	now := time.Now()
	s := session{ctx: t.Context()}
	c := &s.streamCheck
	c.queue(verifyStream, now)
	s.updateStreamCheckLocked(now, false, protocol.Pong_UNSPECIFIED, 0)
	require.Equal(t, verifyStream, c.pending)
	s.traffic.remote.StreamProbe = protocol.Pong_SUPPORTED
	require.False(t, s.recordStreamCheckLocked(context.DeadlineExceeded, now))
	require.Equal(t, verifyStream, c.pending)
	until := c.avoidUntil
	for _, err := range []error{context.Canceled, io.EOF, protocol.ErrFrameTooLarge} {
		require.False(t, s.recordStreamCheckLocked(err, now))
		require.Equal(t, 1, c.failures)
		require.Equal(t, until, c.avoidUntil)
		require.True(t, c.queue(verifyStream, now))
	}
	require.False(t, s.recordStreamCheckLocked(nil, now))
	require.Zero(t, s.streamCheck)
}

func TestStreamCheckRequiresTransferEvidence(t *testing.T) {
	now := time.Now()
	for _, capability := range []protocol.Pong_StreamProbe{protocol.Pong_UNSPECIFIED, 99} {
		var s session
		s.traffic.remote.StreamProbe = capability
		c := &s.streamCheck
		c.queue(verifyStream, now)
		c.queue(failedTransfer, now)
		require.False(t, s.recordStreamCheckLocked(nil, now))
		require.Equal(t, noStreamCheck, c.pending)
		c.queue(verifyStream, now)
		require.False(t, s.recordStreamCheckLocked(nil, now))
		require.Equal(t, 1, c.failures)
		c.queue(failedTransfer, now)
		require.True(t, s.recordStreamCheckLocked(nil, now))
		require.False(t, c.queue(failedTransfer, now))
	}
}

func TestChaosQUICPathNarrowing(t *testing.T) {
	switch runtime.GOOS {
	case "linux", "windows", "darwin":
	default:
		t.Skip("requires QUIC path MTU discovery")
	}
	for _, mode := range []string{"relay lookup", "inbound data", "uplink", "transient"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			var f *fixture
			if mode == "relay lookup" {
				f = newFixture(t, "both", "both", "tcp")
				f.cfg.Members[1].Transit = true
				// A forwarded introduction must occupy at least one full STREAM packet.
				for i := range 48 {
					prefix := netip.PrefixFrom(netip.AddrFrom4([4]byte{172, 16, byte(i), 0}), 24)
					f.cfg.Members[2].RoutedPrefixes = append(f.cfg.Members[2].RoutedPrefixes, prefix)
				}
				f.opts[2].Auth.Certificates = f.issue(f.ips[2], pki.Scope{RoutedPrefixes: []netip.Prefix{netip.MustParsePrefix("172.16.0.0/16")}})
			} else {
				f = newFixture(t, "udp", "udp")
			}
			hub := &f.cfg.Members[1]
			for i := range f.opts {
				f.opts[i].Topology = Topology{Automatic: true, Members: []Member{f.cfg.Members[i]}}
				if i != 1 {
					f.opts[i].Auth.TrustedEndpoints = hub.Endpoints
				}
				f.opts[i].DialTimeout = time.Second
				f.opts[i].Probe.Interval = 200 * time.Millisecond
			}
			if mode == "uplink" {
				// The uplink change must drive the first Ping and learn the capability.
				f.opts[0].Probe.Interval = time.Hour
			}
			sock := f.sockets[1]
			sock.limit = 0
			f.start()
			a, h := f.nodes[0], f.nodes[1]
			_, err := a.ConnectEndpoint(t.Context(), hub.Endpoints[0])
			require.NoError(t, err)
			udp := waitForSession(t, a, h.id)
			inbound := waitForSession(t, h, a.id)
			require.Eventually(t, func() bool {
				a.mu.Lock()
				defer a.mu.Unlock()
				return udp.helloReceived > 0 && !udp.probing && inbound.budget.Load() > 1250
			}, 5*time.Second, 10*time.Millisecond)
			if mode == "relay lookup" {
				_, err = a.ConnectEndpoint(t.Context(), hub.Endpoints[1])
				require.NoError(t, err)
				_, err = f.nodes[2].ConnectEndpoint(t.Context(), hub.Endpoints[1])
				require.NoError(t, err)
				waitForSession(t, h, f.nodes[2].id)
				require.Same(t, udp, a.preferredSession(h.id, true))
			}
			sock.mu.Lock()
			sock.limit = initialQUICPacketSize
			sock.mu.Unlock()
			if mode != "uplink" {
				pong, err := udp.ping(t.Context())
				require.NoError(t, err)
				require.Equal(t, protocol.Pong_SUPPORTED, pong.StreamProbe)
			}
			switch mode {
			case "relay lookup":
				b := f.nodes[2]
				reply, _ := a.lookupTarget(t.Context(), lookupQuery{Target: &b.id, Route: true})
				require.Equal(t, []PeerID{a.id, h.id, b.id}, reply.path)
				require.Equal(t, "tcp", reply.via.kind)
				require.EqualValues(t, 1, a.ControlStatus().LookupTimeouts)
				h.mu.Lock()
				seen := len(h.recentLookups)
				h.mu.Unlock()
				require.Equal(t, 2, seen)
				require.NoError(t, a.startCircuit(t.Context(), reply.path, false, reply.via))
				require.Same(t, reply.via, waitForSession(t, a, b.id).lease.legs[0])
			case "inbound data":
				// The first repair request arrives while the dialer is cooling down.
				a.mu.Lock()
				udp.streamCheck.retryAfter = time.Now().Add(directRetryDelay)
				a.mu.Unlock()
				sender, err := h.OpenIPPort(IPPortOptions{Deliver: func(PeerID, []byte) {}})
				require.NoError(t, err)
				delivered := make(chan struct{}, 1)
				_, err = a.OpenIPPort(IPPortOptions{Deliver: func(PeerID, []byte) { delivered <- struct{}{} }})
				require.NoError(t, err)
				packet := testIPv4(h.Addresses().IPv4, a.Addresses().IPv4, string(make([]byte, 1220)))
				require.NoError(t, sender.WriteIP(a.id, packet))
				require.Eventually(t, func() bool {
					a.mu.Lock()
					defer a.mu.Unlock()
					return udp.traffic.remote.StreamProbe == protocol.Pong_REQUESTED
				}, 6*time.Second, 10*time.Millisecond)
				a.mu.Lock()
				udp.streamCheck.retryAfter = time.Now()
				a.mu.Unlock()
				require.Eventually(t, func() bool {
					path := h.preferredSession(a.id, true)
					return path != nil && path != inbound && udp.closed.Load()
				}, 6*time.Second, 10*time.Millisecond)
				require.NoError(t, sender.WriteIP(a.id, packet))
				select {
				case <-delivered:
				case <-time.After(3 * time.Second):
					t.Fatal("data did not resume")
				}
			case "transient":
				a.RecheckUDPPaths(false)
				require.Eventually(t, func() bool {
					path, ok := a.PreferredPath(h.id)
					return ok && path.StreamCheckFailures == 1
				}, 3*time.Second, 5*time.Millisecond)
				// Changing the uplink during the second echo starts a fresh
				// comparison even when the remote endpoint stays the same.
				changed := time.Now()
				a.RecheckUDPPaths(false)
				require.Eventually(t, func() bool {
					path, ok := a.PreferredPath(h.id)
					return ok && path.LastProbeSuccess.After(changed) && path.StreamCheckFailures == 1
				}, 4*time.Second, 5*time.Millisecond)
				sock.mu.Lock()
				sock.limit = 0
				sock.mu.Unlock()
				require.Eventually(t, func() bool {
					path, ok := a.PreferredPath(h.id)
					return ok && path.StreamCheckFailures == 0
				}, 2*time.Second, 5*time.Millisecond)
				require.Same(t, udp, a.preferredSession(h.id, true))
				return
			case "uplink":
				path, ok := a.PreferredPath(h.id)
				require.True(t, ok)
				require.Zero(t, path.LastProbeSuccess)
				a.RecheckUDPPaths(true)
				a.mu.Lock()
				probing := udp.probing
				a.mu.Unlock()
				require.False(t, probing)
				for range 8 {
					a.RecheckUDPPaths(false)
				}
			}
			require.Eventually(t, func() bool {
				for _, path := range a.Paths() {
					if path.Peer == h.id && path.Transport == "udp" && !path.StreamRecoveredAt.IsZero() {
						return udp.closed.Load() && path.Outgoing && path.StreamCheckFailures == 0
					}
				}
				return false
			}, 9*time.Second, 10*time.Millisecond)
			a.mu.Lock()
			fresh, _ := a.directContactLocked(endpointDialKey{peer: h.id, endpoint: hub.Endpoints[0]}, Auto, true)
			a.mu.Unlock()
			require.NotNil(t, fresh)
			_, err = fresh.echo(t.Context(), streamProbeSize)
			require.NoError(t, err)
		})
	}
}
