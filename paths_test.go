package waysplice

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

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
	direct := a.preferredSession(c.id, true)
	require.NotNil(t, direct)
	a.mu.Lock()
	a.preferredSessionLocked(a.peers[fast.id], true, nil).rtt = 3 * time.Millisecond
	a.preferredSessionLocked(a.peers[slow.id], true, nil).rtt = 10 * time.Millisecond
	direct.rtt = 100 * time.Millisecond
	paths := a.peers[c.id]
	a.mu.Unlock()
	a.probeAlternatePaths(c.id)
	require.Zero(t, a.ControlStatus().Circuits)
	require.NoError(t, fast.SetTransitDraining(true))
	a.mu.Lock()
	direct.lastIPTraffic = time.Now()
	direct.rtt = 6 * time.Millisecond
	trial, fallback := a.alternateRelayLocked(c.id, direct.lastIPTraffic)
	backoff := paths.nextRelayTrial
	direct.rtt = 100 * time.Millisecond
	paths.nextRelayTrial = time.Time{}
	a.mu.Unlock()
	require.Empty(t, trial)
	require.False(t, fallback)
	require.True(t, backoff.After(time.Now()))
	require.NoError(t, a.ApplyPathPolicy(PathPolicy{Default: PreferDirect}))
	a.probeAlternatePaths(c.id)
	require.Zero(t, fast.RelayStatus().RejectedDraining)
	require.NoError(t, a.ApplyPathPolicy(PathPolicy{}))
	a.probeAlternatePaths(c.id)
	require.EqualValues(t, 1, fast.RelayStatus().RejectedDraining)
	a.probeAlternatePaths(c.id)
	require.Zero(t, a.ControlStatus().Circuits)
	require.EqualValues(t, 1, fast.RelayStatus().RejectedDraining)

	// A change in latency order must not select the same draining peer twice.
	a.mu.Lock()
	a.preferredSessionLocked(a.peers[fast.id], true, nil).rtt = 20 * time.Millisecond
	paths.nextRelayTrial = time.Time{}
	a.mu.Unlock()
	a.probeAlternatePaths(c.id)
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
	a.mu.Lock()
	direct.failures = 0
	a.mu.Unlock()
	a.prunePaths()
	require.Zero(t, a.ControlStatus().Circuits)
	require.Same(t, direct, a.preferredSession(c.id, false))
	require.Eventually(t, func() bool { return slow.RelayStatus().TransitCircuits == 0 }, 3*time.Second, time.Millisecond)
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
		kind: "relay", rtt: 95 * time.Millisecond, registeredAt: start,
		firewallPeer: direct.firewallPeer, lease: &circuitLease{trial: true},
	}
	pair := pathPair{direct: direct, relay: relay}
	at := start.Add(5 * a.o.Probe.Interval)
	for range 3 {
		require.False(t, a.retireRelayLocked(paths, relay, at))
		paths.recordProbe(pair, direct, direct.rtt, at)
		paths.recordProbe(pair, relay, relay.rtt, at)
	}
	require.True(t, a.retireRelayLocked(paths, relay, at))
	require.True(t, paths.nextRelayTrial.After(at))

	// Either endpoint can win the comparison and start using the circuit.
	idle := start.Add(10 * time.Minute)
	paths.active = relay
	require.False(t, a.retireRelayLocked(paths, relay, idle.Add(-time.Second)))
	paths.active = direct
	relay.lastIPTraffic = start
	require.False(t, a.retireRelayLocked(paths, relay, idle.Add(-time.Second)))
	relay.firewallPeer.Binding[0] ^= 1
	require.False(t, a.retireRelayLocked(paths, relay, idle))
	relay.firewallPeer = direct.firewallPeer
	require.True(t, a.retireRelayLocked(paths, relay, idle))
	require.True(t, paths.nextRelayTrial.IsZero())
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
		require.True(t, a.pingSession(direct, a.o.DialTimeout))
		require.Same(t, direct, a.preferredSession(b.id, false))
	})
}

func TestChaosRelayFirstHopChange(t *testing.T) {
	f := newFixture(t, "both", "both", "tcp")
	f.link(0, 1)
	f.link(1, 2)
	f.cfg.Members[1].Transit = true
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
	require.NoError(t, a.ConnectPeerID(ctx, b.ID()))
	tcp := a.preferredSession(relay.ID(), true)
	require.NotNil(t, tcp)
	require.Equal(t, "tcp", tcp.kind)
	// A new preferred path to the relay cannot migrate the existing stream.
	require.NoError(t, a.ConnectPeerEndpoint(ctx, relay.ID(), udp))
	direct, ok := a.PreferredPath(relay.ID())
	require.True(t, ok)
	require.Equal(t, "udp", direct.Transport)
	path, ok := a.PreferredPath(b.ID())
	require.True(t, ok)
	require.Equal(t, &RelayHop{Addresses: relay.Addresses(), Transport: "tcp", Endpoint: tcp.remoteEndpoint()}, path.FirstHop)
	tcp.close()
	require.Eventually(t, func() bool { _, ok := a.PreferredPath(b.ID()); return !ok }, time.Second, time.Millisecond)
	require.NoError(t, a.ConnectPeerID(ctx, b.ID()))
	next, ok := a.PreferredPath(b.ID())
	require.True(t, ok)
	require.Equal(t, &RelayHop{Addresses: relay.Addresses(), Transport: "udp", Endpoint: udp.Address}, next.FirstHop)
	require.Equal(t, "tcp", path.FirstHop.Transport)
}
