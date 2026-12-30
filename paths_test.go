package waysplice

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"gopkg.d7z.net/waysplice/pki"

	"github.com/stretchr/testify/require"
)

func TestRelaySelectionMargins(t *testing.T) {
	for _, tc := range []struct {
		name                  string
		direct, relay         int
		startRelay, wantRelay bool
	}{
		{"small saving", 8, 6, false, false},
		{"absolute threshold", 15, 10, false, true},
		{"relative threshold", 100, 80, false, true},
		{"keep direct", 100, 85, false, false},
		{"keep relay", 100, 85, true, true},
		{"return threshold", 100, 90, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := &session{kind: "tcp", rtt: time.Duration(tc.direct) * time.Millisecond}
			r := &session{kind: "relay", rtt: time.Duration(tc.relay) * time.Millisecond}
			pair := pathPair{direct: d, relay: r}
			initial, candidate := d, r
			if tc.startRelay {
				initial, candidate = r, d
			}
			paths := peerPaths{active: initial}
			now := time.Now()
			for range 3 {
				paths.recordProbe(pair, candidate, candidate.rtt, now)
				require.Same(t, initial, paths.active)
				paths.recordProbe(pair, initial, initial.rtt, now)
				now = now.Add(time.Second)
			}
			require.Equal(t, tc.wantRelay, paths.active == r)
		})
	}
}

func TestRelaySelectionFreshnessAndRecovery(t *testing.T) {
	d := &session{kind: "udp", rtt: 100 * time.Millisecond}
	r := &session{kind: "relay", rtt: 15 * time.Millisecond}
	pair := pathPair{direct: d, relay: r}
	p := peerPaths{active: d}
	at := time.Now()
	sample := func(s *session, ms int) {
		at = at.Add(time.Second)
		p.recordProbe(pair, s, time.Duration(ms)*time.Millisecond, at)
	}

	sample(r, 15)
	sample(d, 100)
	for range 5 {
		sample(r, 15)
	}
	require.Same(t, d, pair.preferred(p.active))

	// A spike still affects the EWMA after the latest RTT has recovered.
	for range 3 {
		sample(d, 15)
		sample(r, 15)
	}
	require.Same(t, d, pair.preferred(p.active))
	for range 4 {
		sample(d, 100)
		sample(r, 81)
		sample(d, 100)
		sample(r, 79)
	}
	require.Same(t, d, pair.preferred(p.active))
	for range 3 {
		sample(d, 100)
		sample(r, 15)
	}
	require.Same(t, r, pair.preferred(p.active))

	d.rtt = 12 * time.Millisecond
	for range 14 {
		sample(d, 12)
		sample(r, 15)
	}
	require.Same(t, r, pair.preferred(p.active))
	sample(d, 12)
	sample(r, 15)
	require.Same(t, d, pair.preferred(p.active))

	d.failures++
	p.recordProbe(pair, d, 0, at)
	require.Same(t, r, pair.preferred(p.active))
	d.failures = 0
	sample(d, 12)
	require.Same(t, r, pair.preferred(p.active))
	r.failures++
	p.recordProbe(pair, r, 0, at)
	require.Same(t, d, pair.preferred(p.active))
}

func TestRelayCongestionAndCooldown(t *testing.T) {
	d := &session{kind: "udp", rtt: 100 * time.Millisecond}
	r := &session{kind: "relay", rtt: 150 * time.Millisecond}
	pair := pathPair{direct: d, relay: r}
	now := time.Now()
	paths := peerPaths{active: r, lastQualitySwitch: now}
	round := func(relayRTT time.Duration) {
		now = now.Add(time.Second)
		paths.recordProbe(pair, d, d.rtt, now)
		paths.recordProbe(pair, r, relayRTT, now)
	}
	round(r.rtt)
	round(90 * time.Millisecond)
	round(r.rtt)
	round(r.rtt)
	require.Same(t, r, paths.active)
	round(r.rtt)
	require.Same(t, d, paths.active)

	r.rtt = 13 * time.Millisecond
	for range 29 {
		round(r.rtt)
	}
	require.Same(t, d, paths.active)
	round(r.rtt)
	require.Same(t, r, paths.active)

	// A failed capacity trial must not delay a different direct path's recovery.
	paths.lastSecondary = d
	paths.demandUntil = now.Add(time.Minute)
	paths.splitRetryAfter = now.Add(pathHoldDown)
	d.rtt = time.Millisecond
	for range pathDecisionRounds {
		round(r.rtt)
	}
	require.Same(t, r, paths.active)
	d = &session{kind: "udp", rtt: 2 * time.Millisecond}
	pair.direct = d
	for range pathDecisionRounds {
		round(r.rtt)
	}
	require.Same(t, d, paths.active)
}

func TestUDPRecoveryDuringHoldDown(t *testing.T) {
	f := newFixture(t, "", "")
	f.start()
	n, peer := f.nodes[0], f.nodes[1].id
	n.mu.Lock()
	defer n.mu.Unlock()
	now := time.Now()
	until := now.Add(time.Minute)
	tcp := &session{n: n, peer: peer, kind: "tcp", rtt: 100 * time.Millisecond, until: until}
	udp := &session{n: n, peer: peer, kind: "udp", rtt: 95 * time.Millisecond, until: until}
	other := &session{n: n, peer: peer, kind: "udp", rtt: 96 * time.Millisecond, until: until}
	paths := peerPaths{sessions: []*session{tcp, udp, other}, active: tcp, lastQualitySwitch: now}
	round := func() {
		now = now.Add(time.Second)
		pair := n.pathCandidatesLocked(&paths, false, nil)
		for _, path := range paths.sessions {
			paths.recordProbe(pair, path, path.rtt, now)
		}
	}
	// TCP's transport penalty alone must not interrupt the hold-down.
	for range 3 {
		round()
	}
	// Two recovered QUIC paths trade places by less than the switch margin.
	udp.rtt, other.rtt = 2*time.Millisecond, 3*time.Millisecond
	round()
	udp.rtt, other.rtt = other.rtt, udp.rtt
	round()
	require.Same(t, tcp, paths.active)
	udp.rtt, other.rtt = other.rtt, udp.rtt
	round()
	require.Same(t, udp, paths.active)
}

func TestRelayTrialLifecycle(t *testing.T) {
	f := newFixture(t, "tcp", "tcp", "tcp", "tcp")
	for _, via := range []int{1, 2} {
		f.link(0, via)
		f.link(via, 3)
		f.cfg.Members[via].Transit = true
	}
	for i := range f.opts {
		f.opts[i].MaintenanceInterval = time.Hour
		f.opts[i].Probe.Interval = time.Minute
	}
	f.start()
	a, fast, slow, c := f.nodes[0], f.nodes[1], f.nodes[2], f.nodes[3]
	if comparePeer(a.id, c.id) > 0 {
		a, c = c, a
	}
	for _, peer := range []*Node{fast, slow, c} {
		require.NoError(t, a.ConnectPeerID(t.Context(), peer.id))
	}
	// The far end accepts a trial only after registering the original session.
	waitForSession(t, c, a.id)
	direct := a.preferredSession(c.id, true)
	require.NotNil(t, direct)
	a.mu.Lock()
	a.preferredSessionLocked(a.peers[fast.id], true, nil).rtt = 3 * time.Millisecond
	a.preferredSessionLocked(a.peers[slow.id], true, nil).rtt = 10 * time.Millisecond
	direct.rtt = 100 * time.Millisecond
	paths := a.peers[c.id]
	a.mu.Unlock()
	a.probeAlternatePaths(t.Context(), c.id)
	require.Zero(t, a.ControlStatus().Circuits)
	require.NoError(t, fast.SetTransitDraining(true))
	a.mu.Lock()
	now := time.Now()
	direct.lastIPTraffic = now
	direct.rtt = 6 * time.Millisecond
	trial := a.alternateRelayLocked(c.id, now)
	direct.rtt = 100 * time.Millisecond
	retry := a.alternateRelayLocked(c.id, now.Add(time.Second))
	paths.lastRelayTrial = time.Time{}
	a.mu.Unlock()
	require.Zero(t, trial)
	require.Zero(t, retry)
	require.NoError(t, a.ApplyPathPolicy(PathPolicy{Default: PreferDirect}))
	a.probeAlternatePaths(t.Context(), c.id)
	require.Zero(t, fast.RelayStatus().RejectedDraining)
	require.NoError(t, a.ApplyPathPolicy(PathPolicy{}))
	a.probeAlternatePaths(t.Context(), c.id)
	require.EqualValues(t, 1, fast.RelayStatus().RejectedDraining)
	a.probeAlternatePaths(t.Context(), c.id)
	require.Zero(t, a.ControlStatus().Circuits)
	require.EqualValues(t, 1, fast.RelayStatus().RejectedDraining)

	// A change in latency order must not select the same draining peer twice.
	a.mu.Lock()
	a.preferredSessionLocked(a.peers[fast.id], true, nil).rtt = 20 * time.Millisecond
	paths.lastRelayTrial = time.Time{}
	a.mu.Unlock()
	a.probeAlternatePaths(t.Context(), c.id)
	require.Equal(t, 1, slow.RelayStatus().TransitCircuits)
	require.Same(t, direct, a.preferredSession(c.id, false))
	a.mu.Lock()
	relay := a.pathCandidatesLocked(paths, false, nil).relay
	a.mu.Unlock()
	require.NotNil(t, relay)
	require.ErrorIs(t, a.startCircuit(t.Context(), relay.path, true), ErrPathPolicy)
	a.prunePaths()
	require.Equal(t, 1, a.ControlStatus().Circuits)
	a.mu.Lock()
	relay.lastIPTraffic = time.Now().Add(-10 * time.Minute)
	direct.failures = 1
	a.mu.Unlock()
	a.prunePaths()
	require.Same(t, relay, a.preferredSession(c.id, false))
	require.True(t, a.pingSession(direct, time.Second))
	a.prunePaths()
	require.Same(t, direct, a.preferredSession(c.id, false))
	require.Eventually(t, func() bool {
		return a.ControlStatus().Circuits == 0 && slow.RelayStatus().TransitCircuits == 0
	}, 3*time.Second, time.Millisecond)
}

func TestRelayTrialRetirement(t *testing.T) {
	f := newFixture(t, "tcp", "tcp")
	f.start()
	a, b := f.nodes[0], f.nodes[1]
	require.NoError(t, a.ConnectPeerID(t.Context(), b.id))
	a.mu.Lock()
	defer a.mu.Unlock()
	paths := a.peers[b.id]
	direct := a.preferredSessionLocked(paths, true, nil)
	direct.rtt = 100 * time.Millisecond
	start := time.Now()
	relay := &session{
		kind: "relay", outgoing: true, rtt: 95 * time.Millisecond, registeredAt: start,
		firewallPeer: direct.firewallPeer, lease: &circuitLease{trial: true},
	}
	pair := pathPair{direct: direct, relay: relay}
	at := start.Add(5 * a.o.Probe.Interval)
	direct.lastProbeSuccess = at
	for range 3 {
		require.False(t, a.retireRelayLocked(paths, relay, at))
		paths.recordProbe(pair, direct, direct.rtt, at)
		paths.recordProbe(pair, relay, relay.rtt, at)
	}
	require.True(t, a.retireRelayLocked(paths, relay, at))
	require.Equal(t, at, paths.lastRelayTrial)

	// Either endpoint can win the comparison and start using the circuit.
	idle := start.Add(10 * time.Minute)
	paths.active = relay
	require.False(t, a.retireRelayLocked(paths, relay, idle.Add(-time.Second)))
	paths.active = direct
	relay.lastIPTraffic = start
	require.False(t, a.retireRelayLocked(paths, relay, idle.Add(-time.Second)))
	require.False(t, a.retireRelayLocked(paths, relay, idle))
	direct.lastProbeSuccess = idle
	relay.firewallPeer.Binding[0] ^= 1
	require.False(t, a.retireRelayLocked(paths, relay, idle))
	relay.firewallPeer = direct.firewallPeer
	require.True(t, a.retireRelayLocked(paths, relay, idle))
	require.True(t, paths.lastRelayTrial.IsZero())
}

func TestAutomaticRelayDuringSlowDirectDial(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t, "", "", "")
		f.cfg.Automatic = true
		f.cfg.Members[1].Transit = true
		f.cfg.Members[2].Endpoints = []Endpoint{{"tcp", netip.MustParseAddrPort("192.0.2.3:4242")}}
		f.opts[0].PathPolicy.Default = PreferDirect
		f.opts[0].Transport.DialTCP = func(ctx context.Context, _, _ string) (net.Conn, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		f.start()
		a, relay, b := f.nodes[0], f.nodes[1], f.nodes[2]
		connectPipe(t, a, b)
		connectPipe(t, a, relay)
		connectPipe(t, relay, b)
		synctest.Wait()
		direct := a.preferredSession(b.id, true)
		a.mu.Lock()
		direct.recordIPTrafficLocked(time.Now())
		a.probes.active = maxPathProbes
		a.mu.Unlock()
		// No virtual time elapses while the fallback wins and cancels the dial.
		require.False(t, a.pingSession(direct, 0))
		synctest.Wait()
		path, ok := a.PreferredPath(b.id)
		require.True(t, ok)
		require.Equal(t, []PeerID{a.id, relay.id, b.id}, path.Circuit)
		require.Empty(t, a.alternateProbeSlots)
		require.Empty(t, a.directDials)
		// Once slots free up, validate the replacement without waiting for a tick.
		a.mu.Lock()
		a.probes.active = 0
		a.dispatchProbesLocked()
		a.mu.Unlock()
		synctest.Wait()
		path, ok = a.PreferredPath(b.id)
		require.True(t, ok)
		require.Equal(t, time.Now(), path.LastProbeSuccess)
		circuit := a.preferredSession(b.id, false)
		for range pathDecisionRounds - 1 {
			require.True(t, a.pingSession(direct, a.o.DialTimeout))
			require.True(t, a.pingSession(circuit, a.o.DialTimeout))
		}
		require.False(t, a.pingSession(direct, 0))
		synctest.Wait()
		require.Zero(t, a.peers[b.id].comparison.switchRounds)
		for range pathDecisionRounds {
			require.Same(t, circuit, a.preferredSession(b.id, false))
			require.True(t, a.pingSession(direct, a.o.DialTimeout))
			require.True(t, a.pingSession(circuit, a.o.DialTimeout))
		}
		require.Same(t, direct, a.preferredSession(b.id, false))
		require.Equal(t, "direct preference", a.peers[b.id].switchReason)
	})
}

func TestChaosRelayFirstHopChange(t *testing.T) {
	for _, side := range []string{"initiator", "receiver"} {
		t.Run(side, func(t *testing.T) {
			f := newFixture(t, "both", "both", "tcp")
			f.link(0, 1)
			f.link(1, 2)
			f.cfg.Members[1].Transit = true
			f.cfg.Automatic = side == "initiator"
			udp := f.cfg.Members[1].Endpoints[0]
			f.cfg.Members[0].Endpoints = nil
			f.cfg.Members[1].Endpoints = f.cfg.Members[1].Endpoints[1:]
			for i := range f.opts {
				f.opts[i].MaintenanceInterval = time.Hour
			}
			f.start()
			a, relay, b := f.nodes[0], f.nodes[1], f.nodes[2]
			ctx := t.Context()
			require.NoError(t, a.SetPeerPathPolicy(b.ID(), RelayOnly))
			require.NoError(t, b.SetPeerPathPolicy(a.ID(), RelayOnly))
			require.NoError(t, a.ConnectPeerID(ctx, relay.ID()))
			waitForSession(t, relay, a.id)
			require.NoError(t, b.ConnectPeerID(ctx, relay.ID()))
			waitForSession(t, relay, b.id)
			if side == "initiator" {
				require.NoError(t, a.ConnectPeerID(ctx, b.ID()))
				waitForSession(t, b, a.id)
			} else {
				require.NoError(t, b.ConnectPeerID(ctx, a.ID()))
			}
			original := waitForSession(t, a, b.id)
			require.Equal(t, side == "initiator", original.outgoing)
			require.True(t, a.pingSession(original, time.Second))
			tcp := a.preferredSession(relay.ID(), true)
			require.NotNil(t, tcp)
			require.Equal(t, "tcp", tcp.kind)
			// A new preferred path to the relay cannot migrate the existing stream.
			require.NoError(t, a.ConnectPeerEndpoint(ctx, relay.ID(), udp))
			a.mu.Lock()
			legs := slices.Clone(a.peers[relay.id].sessions)
			a.mu.Unlock()
			for range 4 {
				for _, s := range legs {
					require.True(t, a.pingSession(s, time.Second))
				}
			}
			direct, ok := a.PreferredPath(relay.ID())
			require.True(t, ok)
			require.Equal(t, "udp", direct.Transport)
			path, ok := a.PreferredPath(b.ID())
			require.True(t, ok)
			require.Equal(t, &RelayHop{Addresses: relay.Addresses(), Transport: "tcp", Endpoint: tcp.remoteEndpoint()}, path.FirstHop)
			a.mu.Lock()
			original.recordIPTrafficLocked(time.Now())
			a.mu.Unlock()
			if original.outgoing {
				require.NoError(t, relay.SetTransitDraining(true))
				a.probeAlternatePaths(ctx, b.id)
				a.probeAlternatePaths(ctx, b.id)
				require.EqualValues(t, 1, relay.RelayStatus().RejectedDraining)
				require.NoError(t, relay.SetTransitDraining(false))
				a.mu.Lock()
				a.peers[b.id].lastRelayTrial = time.Now().Add(-relayTrialInterval)
				a.mu.Unlock()

				// A reverse review is still in flight when the dialer retries.
				reverse := b.preferredSession(a.id, false)
				b.mu.Lock()
				reverse.recordIPTrafficLocked(time.Now())
				b.mu.Unlock()
				crossed := &circuitLease{n: b, path: reverse.path, trial: true}
				require.True(t, crossed.reserve())
				defer crossed.close()
			}
			a.probeAlternatePaths(ctx, b.id)
			require.Equal(t, 2, relay.RelayStatus().TransitCircuits)
			require.Same(t, original, a.preferredSession(b.id, false))
			require.Eventually(t, func() bool {
				b.mu.Lock()
				defer b.mu.Unlock()
				return len(b.peers[a.id].sessions) == 2
			}, time.Second, time.Millisecond)
			require.ErrorIs(t, a.startCircuit(ctx, original.path, true), ErrPathPolicy)
			require.True(t, a.pingSession(original, time.Second))
			tcp.close()
			require.Eventually(t, func() bool {
				next, ok := a.PreferredPath(b.ID())
				return ok && next.FirstHop != nil && next.FirstHop.Transport == "udp" && next.FirstHop.Endpoint == udp.Address
			}, time.Second, time.Millisecond)
			require.Equal(t, "tcp", path.FirstHop.Transport)
		})
	}
}

func TestRecoveryReplacesFailedContact(t *testing.T) {
	for _, network := range []string{"tcp", "udp"} {
		t.Run(network, func(t *testing.T) {
			f := newFixture(t, network, network)
			for i := range f.opts {
				f.opts[i].MaintenanceInterval = time.Hour
			}
			f.start()
			a, b := f.nodes[0], f.nodes[1]
			require.NoError(t, a.ConnectPeerID(t.Context(), b.id))
			old := waitForSession(t, a, b.id)
			a.mu.Lock()
			old.recordIPTrafficLocked(time.Now())
			a.mu.Unlock()
			require.False(t, a.pingSession(old, 0))
			require.Eventually(t, func() bool {
				current := a.preferredSession(b.id, true)
				return current != nil && current != old && old.closed.Load()
			}, 3*time.Second, 10*time.Millisecond)
			next := a.preferredSession(b.id, true)
			require.Equal(t, old.contactEndpoint(), next.contactEndpoint())
			require.True(t, a.pingSession(next, time.Second))
		})
	}
}

func TestTransitBackupMaintenance(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t, "", "", "")
		f.cfg.Automatic = true
		f.cfg.Members[1].Transit = true
		f.cfg.Members[2].Endpoints = []Endpoint{{"tcp", netip.MustParseAddrPort("192.0.2.5:4242")}}
		for i := range f.opts {
			f.opts[i].MaintenanceInterval = DefaultMaintenanceInterval
		}
		var dials int
		f.opts[1].Transport.DialTCP = func(context.Context, string, string) (net.Conn, error) {
			dials++
			return nil, net.ErrClosed
		}
		f.start()
		a, hub, b := f.nodes[0], f.nodes[1], f.nodes[2]
		connectPipe(t, a, hub)
		connectPipe(t, hub, b)
		require.NoError(t, a.SetPeerPathPolicy(b.id, RelayOnly))
		require.NoError(t, b.SetPeerPathPolicy(a.id, RelayOnly))
		require.NoError(t, a.ConnectPeerID(t.Context(), b.id))
		var delivered int
		_, err := b.OpenIPPort(IPPortOptions{Deliver: func(PeerID, []byte) { delivered++ }})
		require.NoError(t, err)
		port, err := a.OpenIPPort(IPPortOptions{Deliver: func(PeerID, []byte) {}})
		require.NoError(t, err)
		pkt := testIPv4(f.ips[0], f.ips[2], "live")
		send := func() {
			for range 30 {
				require.NoError(t, port.WriteIP(b.id, pkt))
				advanceProbes(2 * time.Second)
			}
		}
		send()
		first := dials
		send()
		require.Equal(t, first+1, dials)
		require.Equal(t, 60, delivered)
		require.Equal(t, 1, hub.RelayStatus().TransitCircuits)
		connectPipe(t, b, hub)
		advanceProbes(2 * time.Minute)
		require.Equal(t, first+1, dials)
	})
}

func TestExplicitRelayBackupAfterReplacement(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t, "", "", "", "")
		for _, i := range []int{1, 2} {
			f.link(0, i)
			f.link(i, 3)
			f.cfg.Members[i].Transit = true
		}
		f.start()
		a, left, right, b := f.nodes[0], f.nodes[1], f.nodes[2], f.nodes[3]
		for _, relay := range []*Node{left, right} {
			connectPipe(t, a, relay)
			connectPipe(t, relay, b)
			require.NoError(t, a.startCircuit(t.Context(), []PeerID{a.id, relay.id, b.id}, false))
			synctest.Wait()
		}

		// The first circuit closes mid-trial. Its replacement becomes a
		// permanent backup while the other route carries the traffic.
		old := b.preferredSession(a.id, false)
		old.lastIPTraffic = time.Now()
		require.NoError(t, b.startCircuit(t.Context(), old.path, true))
		synctest.Wait()
		old.close()
		synctest.Wait()
		active := b.preferredSession(a.id, false)
		require.Equal(t, right.id, active.path[1])
		active.lastIPTraffic = time.Now()
		require.NoError(t, b.startCircuit(t.Context(), active.path, true))
		synctest.Wait()
		require.Equal(t, 1, left.RelayStatus().TransitCircuits)
		require.Equal(t, 2, right.RelayStatus().TransitCircuits)
	})
}

func TestRelayReviewAndRetirement(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t, "", "", "", "")
		f.cfg.Automatic = true
		f.cfg.Members[1].Transit = true
		f.cfg.Members[2].Transit = true
		for i := range f.opts {
			f.opts[i].MaintenanceInterval = time.Hour
			f.opts[i].Probe.Interval = 2 * time.Second
		}
		f.start()
		a, left, right, b := f.nodes[0], f.nodes[1], f.nodes[2], f.nodes[3]
		connectPipe(t, a, left)
		connectPipe(t, left, right)
		connectPipe(t, right, b)
		require.NoError(t, a.SetPeerPathPolicy(b.id, RelayOnly))
		require.NoError(t, b.SetPeerPathPolicy(a.id, RelayOnly))
		require.NoError(t, a.ConnectPeerID(t.Context(), b.id))
		synctest.Wait()
		in := b.preferredSession(a.id, false)
		require.NotNil(t, in)
		in.rtt = 50 * time.Millisecond
		now := time.Now()
		in.lastIPTraffic = now
		review := func(at time.Time) relayPlan {
			b.mu.Lock()
			defer b.mu.Unlock()
			return b.alternateRelayLocked(a.id, at)
		}
		require.Zero(t, review(now))

		// A new session to the same neighbor during cooldown gets a fresh trial.
		connectPipe(t, b, left)
		synctest.Wait()
		first := b.preferredSession(left.id, true)
		first.rtt = 5 * time.Millisecond
		require.Equal(t, left.id, review(now).via)
		advanceProbes(time.Second)
		first.close()
		synctest.Wait()
		connectPipe(t, b, left)
		synctest.Wait()
		b.preferredSession(left.id, true).rtt = 5 * time.Millisecond
		require.Zero(t, review(time.Now()))
		in.lastIPTraffic = time.Now()
		require.Equal(t, left.id, review(now.Add(time.Minute)).via)

		later := now.Add(11 * time.Minute)
		require.Zero(t, review(later))
		in.lastIPTraffic = later
		plan := review(later)
		require.Equal(t, in.path, plan.path)
		require.Zero(t, review(later.Add(time.Second)))

		// Refusing admission on a draining hop must leave the working circuit intact.
		require.NoError(t, right.SetTransitDraining(true))
		require.Error(t, b.startCircuit(t.Context(), plan.path, true))
		synctest.Wait()
		require.Same(t, in, b.preferredSession(a.id, false))
		require.True(t, b.pingSession(in, time.Second))
		require.NoError(t, right.SetTransitDraining(false))
		in.lastIPTraffic = time.Now()
		// A successful handshake under a new grant cannot replace the old circuit.
		require.NoError(t, b.ReloadCertificates(t.Context(), f.issue(b.Addresses().IPv4, pki.Scope{})))
		require.Error(t, b.startCircuit(t.Context(), plan.path, true))
		synctest.Wait()
		require.Equal(t, 1, left.RelayStatus().TransitCircuits)
		require.Same(t, in, b.preferredSession(a.id, false))
		require.NoError(t, b.ReloadCertificates(t.Context(), f.opts[3].Auth.Certificates))
		require.NoError(t, b.startCircuit(t.Context(), plan.path, true))
		synctest.Wait()
		require.Equal(t, 2, left.RelayStatus().TransitCircuits)
		require.ErrorIs(t, b.startCircuit(t.Context(), plan.path, true), ErrPathPolicy)
		advanceProbes(pathHoldDown)
		b.prunePaths()
		synctest.Wait()
		require.Equal(t, 1, left.RelayStatus().TransitCircuits)
		require.Same(t, in, b.preferredSession(a.id, false))

		// Once a fresh direct path has taken over, the original automatic
		// circuit no longer needs to hold a reservation indefinitely.
		require.NoError(t, a.SetPeerPathPolicy(b.id, PreferDirect))
		require.NoError(t, b.SetPeerPathPolicy(a.id, PreferDirect))
		connectPipe(t, a, b)
		synctest.Wait()
		direct := a.preferredSession(b.id, true)
		out := a.peers[b.id].sessions[0]
		require.Same(t, out, a.preferredSession(b.id, false))
		out.lastIPTraffic = time.Now().Add(-relayIdleTimeout)
		a.prunePaths()
		require.Equal(t, 1, left.RelayStatus().TransitCircuits)
		for range pathDecisionRounds {
			require.NoError(t, a.SetPeerPathPolicy(b.id, PreferDirect))
			require.Same(t, out, a.preferredSession(b.id, false))
			require.True(t, a.pingSession(out, time.Second))
			require.True(t, a.pingSession(direct, time.Second))
		}
		a.prunePaths()
		synctest.Wait()
		require.Zero(t, left.RelayStatus().TransitCircuits)
		require.Same(t, direct, a.preferredSession(b.id, false))
	})
}

func TestRelayQualityRequiresSustainedGain(t *testing.T) {
	old := &session{kind: "relay", rtt: 100 * time.Millisecond}
	next := &session{kind: "relay", rtt: 79 * time.Millisecond}
	paths := peerPaths{active: old}
	at := time.Now()
	round := func(sample time.Duration) {
		at = at.Add(time.Second)
		pair := pathPair{relay: next}
		paths.recordProbe(pair, old, old.rtt, at)
		paths.recordProbe(pair, next, sample, at)
	}
	for range 4 {
		round(79 * time.Millisecond)
		round(81 * time.Millisecond)
	}
	require.Same(t, old, paths.active)
	for range 3 {
		round(79 * time.Millisecond)
	}
	require.Same(t, next, paths.active)
	old.rtt = 20 * time.Millisecond
	old, next = next, old
	for range 3 {
		round(next.rtt)
	}
	require.Same(t, old, paths.active)
	old.failures++
	paths.recordProbe(pathPair{relay: next}, old, 0, at)
	require.Same(t, next, paths.active)
	require.Equal(t, "failover", paths.switchReason)
}

func TestChaosLastPathClosesDuringRecovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t, "", "")
		f.cfg.Members[1].Endpoints = []Endpoint{{"tcp", netip.MustParseAddrPort("192.0.2.2:4242")}}
		var calls int
		f.opts[0].Transport.DialTCP = func(ctx context.Context, _, _ string) (net.Conn, error) {
			calls++
			if calls == 1 {
				<-ctx.Done()
				return nil, ctx.Err()
			}
			client, server := net.Pipe()
			go func() {
				b := f.nodes[1]
				_, _ = b.attachTLS(b.ctx, server, f.nodes[0].id, nil, false, nil, netip.AddrPort{})
			}()
			return client, nil
		}
		f.start()
		a, b := f.nodes[0], f.nodes[1]
		connectPipe(t, a, b)
		synctest.Wait()
		old := a.preferredSession(b.id, false)
		old.lastIPTraffic = time.Now()
		require.False(t, a.pingSession(old, 0))
		synctest.Wait()
		require.Equal(t, 1, calls)
		old.close()
		synctest.Wait()
		fresh := a.preferredSession(b.id, false)
		require.NotNil(t, fresh)
		require.True(t, a.pingSession(fresh, time.Second))
		require.Equal(t, 2, calls)
		require.Empty(t, a.alternateProbeSlots)
		require.Empty(t, a.attempts)
	})
}

func TestIPv6PreferenceNeedsComparableSamples(t *testing.T) {
	for _, kind := range []string{"tcp", "udp"} {
		v4 := &session{kind: kind, rtt: 14 * time.Millisecond, endpoint: netip.MustParseAddrPort("192.0.2.3:4242")}
		v6 := &session{kind: kind, rtt: 15 * time.Millisecond, endpoint: netip.MustParseAddrPort("[2001:db8::3]:4242")}
		backup := &session{kind: kind, rtt: 13 * time.Millisecond, endpoint: netip.MustParseAddrPort("192.0.2.4:4242")}
		require.True(t, v6.outranks(backup, v4, nil))
		require.False(t, backup.outranks(v6, v4, nil))
		paths := peerPaths{active: v4}
		now := time.Now()
		round := func(rtt time.Duration) {
			now = now.Add(2 * time.Second)
			pair := pathPair{direct: v6}
			paths.recordProbe(pair, v4, v4.rtt, now)
			paths.recordProbe(pair, v6, rtt, now)
		}
		for range 2 {
			round(v6.rtt)
		}
		round(40 * time.Millisecond)
		v6.firewallPeer.Binding[0]++
		for range 3 {
			round(v6.rtt)
		}
		v6.firewallPeer.Binding[0]--
		v6.rtt = 70 * time.Millisecond
		for range 3 {
			round(14 * time.Millisecond)
		}
		v6.rtt = 15 * time.Millisecond
		for range pathDecisionRounds {
			require.Same(t, v4, paths.active)
			round(v6.rtt)
		}
		require.Same(t, v6, paths.active)
		require.Equal(t, "ipv6 preference", paths.switchReason)
		v6.failures++
		paths.recordProbe(pathPair{direct: v4}, v6, 0, now)
		require.Same(t, v4, paths.active)
		require.Equal(t, "failover", paths.switchReason)
	}
}
