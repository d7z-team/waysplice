package waysplice

import (
	"math/rand/v2"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

func samplePath(s *session, now time.Time, ms int, loss uint64) {
	s.updateProbeStatsLocked(now, time.Duration(ms)*time.Millisecond, s.sent+100, s.lost+loss, ms > 0)
	s.n.reviewPathQualityLocked(s.n.peers[s.peer], s, now)
}

// Keep probe scheduling out of tests that control arrival order and time.
func newTestPaths(t *testing.T, transports ...string) *peerPaths {
	t.Helper()
	f := newFixture(t, "", "")
	o := f.opts[0]
	o.Topology, o.Probe.Interval = f.cfg, 2*time.Second
	n, err := New(t.Context(), o)
	require.NoError(t, err)
	peer, now := f.cfg.Members[1].ID, time.Now()
	p := &peerPaths{}
	n.peers[peer] = p
	for _, kind := range transports {
		n.addSessionLocked(p, &session{n: n, peer: peer, kind: kind, registeredAt: now, until: now.Add(time.Hour)}, nil)
	}
	t.Cleanup(func() {
		delete(n.peers, peer)
		n.Close()
	})
	return p
}

func TestPathQuality(t *testing.T) {
	for _, tc := range []struct {
		name, primary, backup string
		current, next, jitter int
		loss                  uint64
		switchPath            bool
	}{
		{"small difference", "tcp", "udp", 10, 8, 0, 0, false},
		{"comparable IPv6", "udp", "udp", 14, 15, 0, 0, false},
		{"absolute margin", "ws", "wss", 15, 10, 0, 0, true},
		{"relative margin", "udp", "tcp", 100, 80, 0, 0, true},
		{"similar cost", "tcp", "tcp", 100, 85, 0, 0, false},
		{"steady loss", "udp", "wss", 60, 58, 0, 4, true},
		{"steady jitter", "udp", "tcp", 60, 60, 10, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newTestPaths(t, tc.primary, tc.backup)
			a, b := p.active, p.sessions[1]
			a.endpoint = netip.MustParseAddrPort("192.0.2.1:42")
			b.endpoint = netip.MustParseAddrPort("[2001:db8::1]:42")
			now := time.Now()
			for i := range 15 {
				now = now.Add(2 * time.Second)
				rtt := tc.current + tc.jitter*(2*(i%2)-1)
				samplePath(b, now, tc.next, 0)
				samplePath(a, now, rtt, tc.loss)
				if i < 2 {
					require.Same(t, a, p.active)
				}
			}
			require.Equal(t, tc.switchPath, p.active == b)
		})
	}
}

func TestQualityNeedsFreshPairs(t *testing.T) {
	p := newTestPaths(t, "udp", "tcp")
	a, b := p.active, p.sessions[1]
	now := time.Now()
	round := func(ms int, lost uint64) {
		now = now.Add(2 * time.Second)
		samplePath(a, now, ms, lost)
		samplePath(b, now, 35, 0)
	}
	round(32, 0)
	round(210, 40)
	for range 12 {
		round(32, 0)
	}
	require.Same(t, a, p.active)
	round(100, 0)
	for range 7 {
		samplePath(b, now, 35, 0)
	}
	require.Equal(t, 1, b.comparison.wins)
	now = now.Add(10 * time.Second)
	samplePath(a, now, 100, 0)
	round(100, 0)
	round(100, 0)
	require.Same(t, a, p.active)

	// A fresh backup reply cannot bridge an expired primary sample.
	now = now.Add(3 * time.Second)
	samplePath(b, now, 35, 0)
	now = now.Add(2 * time.Second)
	samplePath(a, now, 100, 0)
	require.Same(t, a, p.active)
	require.Equal(t, 1, b.comparison.wins)

	// Liveness confirmation followed by another reply in the same round.
	b.updateProbeStatsLocked(now, 0, b.sent, b.lost, true)
	b.n.reviewPathQualityLocked(p, b, now)
	samplePath(b, now, 35, 0)
	require.Zero(t, b.comparison.wins)
	for range 2 {
		round(100, 0)
	}
	require.Same(t, a, p.active)
	round(100, 0)
	require.Same(t, b, p.active)
	switched := p.lastSwitch
	for range 14 {
		round(2, 0)
	}
	require.Same(t, b, p.active)
	require.Equal(t, switched, p.lastSwitch)
	round(2, 0)
	require.Same(t, a, p.active)
}

func TestQualityWaitsForContenders(t *testing.T) {
	for _, disconnect := range []bool{false, true} {
		p := newTestPaths(t, "tcp", "udp", "ws")
		primary, fast, slow := p.sessions[0], p.sessions[1], p.sessions[2]
		now := time.Now()
		for range 2 {
			samplePath(primary, now, 80, 0)
			samplePath(fast, now, 10, 0)
			samplePath(slow, now, 20, 0)
			now = now.Add(2 * time.Second)
		}
		samplePath(primary, now, 80, 0)
		if disconnect {
			primary.n.removeSessionLocked(slow)
			samplePath(fast, now, 10, 0)
			require.Same(t, fast, p.active)
			continue
		}
		samplePath(fast, now, 10, 0)
		require.Same(t, primary, p.active)
		// A later sample has invalidated the lead before the last contender replies.
		samplePath(fast, now.Add(time.Second), 200, 0)
		samplePath(slow, now.Add(time.Second), 120, 0)
		require.Same(t, primary, p.active)
	}
}

func TestIdleClearsLoadedCostAfterSwitch(t *testing.T) {
	p := newTestPaths(t, "tcp", "udp")
	a, b := p.active, p.sessions[1]
	now := time.Now()
	a.traffic.sendRate = 1 << 20
	for i := range 5 {
		now = now.Add(2 * time.Second)
		if i == 4 {
			a.traffic.sendRate = 0
		}
		samplePath(a, now, 80, 0)
		if i >= 2 {
			samplePath(b, now, 10, 0)
		}
	}
	require.Same(t, b, p.active)
	for range 24 {
		now = now.Add(2 * time.Second)
		samplePath(a, now, 5, 0)
		samplePath(b, now, 40, 0)
	}
	require.Same(t, a, p.active)
}

func TestQualityAfterNATRebind(t *testing.T) {
	f := newFixture(t, "udp", "udp")
	entry := f.cfg.Members[1].Endpoints[0]
	f.opts[0].Auth.TrustedEndpoints = []Endpoint{entry}
	f.opts[0].PathPolicy.Peers = map[netip.Addr]PathMode{f.ips[1]: PreferStatic}
	for i := range f.opts {
		f.opts[i].MaintenanceInterval = time.Hour
	}
	f.start()
	a, b := f.nodes[0], f.nodes[1]
	require.NoError(t, a.ConnectPeerID(t.Context(), b.id))
	waitForInitialHello(t, a, b)
	s := a.preferredSession(b.id, true)
	a.mu.Lock()
	s.reportedEndpoint = netip.MustParseAddrPort("192.0.2.1:45001")
	samplePath(s, time.Now(), 150, 20)
	a.mu.Unlock()

	a.exchangeHello(s)
	a.mu.Lock()
	defer a.mu.Unlock()
	samplePath(s, time.Now(), 10, 0)
	require.Equal(t, 10*time.Millisecond, s.pathStatusLocked(true).QualityCost)
	require.Equal(t, "static", s.pathStatusLocked(true).Preference)

	// A connection that migrated onto the entry address did not dial it.
	s.endpoint = netip.MustParseAddrPort("192.0.2.1:45001")
	require.Empty(t, s.pathStatusLocked(true).Preference)
	reuse, _ := a.directContactLocked(endpointDialKey{peer: b.id, endpoint: entry}, PreferStatic, true)
	require.Nil(t, reuse)
	a.peerPathOverrides[b.id] = StaticOnly
	require.False(t, a.usableLocked(s))
}

func TestStaticPreferenceDuringQualityChange(t *testing.T) {
	for _, entryRTT := range []int{90, 0} {
		p := newTestPaths(t, "udp", "udp", "tcp")
		primary, fast, entry := p.sessions[0], p.sessions[1], p.sessions[2]
		entry.outgoing, entry.endpoint = true, netip.MustParseAddrPort("192.0.2.1:443")
		entry.n.staticEndpoints = map[Endpoint]bool{{"tcp", entry.endpoint}: true}
		entry.n.peerPathOverrides[entry.peer] = PreferStatic

		// The faster ordinary path has one round's head start.
		now := time.Now()
		samplePath(primary, now, 80, 0)
		samplePath(fast, now, 10, 0)
		round := func(ms int) {
			now = now.Add(2 * time.Second)
			samplePath(primary, now, 80, 0)
			samplePath(fast, now, 10, 0)
			samplePath(entry, now, ms, 0)
		}
		round(90)
		round(entryRTT)
		if entryRTT == 0 {
			require.Same(t, fast, p.active)
			continue
		}
		require.Same(t, primary, p.active)
		round(90)
		require.Same(t, entry, p.active)
	}
}

func TestStaticPreferenceAndDataRecovery(t *testing.T) {
	p := newTestPaths(t, "udp", "tcp", "tcp")
	ordinary, first, second := p.sessions[0], p.sessions[1], p.sessions[2]
	n := first.n
	n.peerPathOverrides[first.peer] = PreferStatic
	ordinary.endpoint = netip.MustParseAddrPort("192.0.2.1:4242")
	first.outgoing, first.endpoint = true, netip.MustParseAddrPort("192.0.2.2:443")
	second.outgoing, second.endpoint = true, netip.MustParseAddrPort("192.0.2.3:443")
	n.staticEndpoints = map[Endpoint]bool{{"tcp", first.endpoint}: true, {"tcp", second.endpoint}: true}
	now := time.Now()
	round := func() {
		now = now.Add(2 * time.Second)
		samplePath(ordinary, now, 5, 0)
		samplePath(second, now, 90, 0)
		samplePath(first, now, 40, 0)
	}
	round()
	round()
	require.Same(t, ordinary, p.active)
	round()
	require.Same(t, first, p.active)
	require.True(t, n.canSplitLocked(first, second))
	require.False(t, n.canSplitLocked(first, ordinary))
	first.degradeIPLocked(p, now, "delivery")
	require.Same(t, second, p.active)
	second.degradeIPLocked(p, now, "delivery")
	require.Same(t, ordinary, p.active)
	until := now.Add(pathHoldDown)
	for now.Before(until) {
		require.Same(t, ordinary, p.active)
		round()
	}
	require.Same(t, first, p.active)
}

func TestRelayCompetesWithAllPaths(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t, "", "", "")
		f.cfg.Automatic = true
		f.cfg.Members[1].Transit = true
		for i := range f.opts {
			f.opts[i].MaintenanceInterval = time.Hour
			f.opts[i].Probe.Interval = 2 * time.Second
		}
		f.start()
		a, h, b := f.nodes[0], f.nodes[1], f.nodes[2]
		connectPipe(t, a, h)
		connectPipe(t, h, b)
		connectPipe(t, a, b)
		connectPipe(t, b, a)
		synctest.Wait()
		require.NoError(t, a.startCircuit(t.Context(), []PeerID{a.id, h.id, b.id}, false, nil))
		synctest.Wait()
		a.mu.Lock()
		defer a.mu.Unlock()
		p := a.peers[b.id]
		require.Len(t, p.sessions, 3)
		primary, backup, relay := p.sessions[0], p.sessions[1], p.sessions[2]
		require.NotNil(t, relay.lease)
		now := time.Now()
		primary.loss = .04
		for i := range 3 {
			now = now.Add(2 * time.Second)
			primary.traffic.sendRate = 1 << 20
			primary.traffic.deliveryRate = 1 << 20
			samplePath(primary, now, 60, 4)
			samplePath(backup, now, 60, 0)
			require.Same(t, primary, p.active)
			samplePath(relay, now, 12, 0)
			if i < 2 {
				require.Same(t, primary, p.active)
			}
		}
		require.Same(t, relay, p.active)
		require.Equal(t, "quality", p.switchReason)
		for range 30 {
			now = now.Add(2 * time.Second)
			samplePath(relay, now, 12, 0)
			samplePath(primary, now, 13, 0)
			samplePath(backup, now, 90, 0)
		}
		require.Same(t, relay, p.active)
		samplePath(relay, now, 0, 0)
		require.Same(t, primary, p.active)
		require.Equal(t, "failover", p.switchReason)
		samplePath(relay, now, 12, 0)
		backup.sample = pathSample{}
		backup.rtt = 0
		samplePath(primary, now, 0, 0)
		require.Same(t, relay, p.active)
	})
}

func TestChaosLoadedPaths(t *testing.T) {
	for seed := range uint64(10) {
		rng := rand.New(rand.NewPCG(seed, 29))
		now := time.Now()
		p := newTestPaths(t, "udp", "udp", "udp", "udp", "udp")
		n := p.active.n
		changes := 0
		for i := range 90 {
			now = now.Add(2 * time.Second)
			active := p.active
			for _, j := range rng.Perm(len(p.sessions)) {
				s := p.sessions[j]
				ms := 20 + rng.IntN(5) - 2
				s.traffic.sendRate = 0
				if s == active {
					ms += 60
					s.lastIPTraffic = now
					s.traffic.sendRate = 1 << 20
				}
				samplePath(s, now, ms, 0)
			}
			if active != p.active {
				changes++
			}
			if i > 15 && i%10 == 0 {
				for _, s := range p.sessions {
					if s != p.active {
						s.closed.Store(true)
						n.addSessionLocked(p, &session{n: n, peer: s.peer, kind: s.kind, until: s.until, registeredAt: now}, s)
						break
					}
				}
			}
		}
		require.Equal(t, 1, changes, "seed %d", seed)
		better := &session{n: n, peer: p.active.peer, kind: "tcp", registeredAt: now, until: now.Add(time.Hour)}
		n.addSessionLocked(p, better, nil)
		for range 3 {
			now = now.Add(2 * time.Second)
			samplePath(p.active, now, 80, 0)
			samplePath(better, now, 6, 0)
		}
		require.Same(t, better, p.active, "seed %d", seed)
	}
}

func TestLoadedRollback(t *testing.T) {
	p := newTestPaths(t, "tcp", "udp")
	a, b := p.active, p.sessions[1]
	now := time.Now()
	var reasons []string
	for i := range 65 {
		now = now.Add(2 * time.Second)
		before := p.active
		for _, s := range p.sessions {
			ms := 12
			s.traffic.sendRate = 0
			if s == before {
				s.traffic.sendRate = 1 << 20
				s.lastIPTraffic = now
				if s == b {
					ms = 120
					if i == 4 || i == 6 {
						s.traffic.sendRate = 0
					}
				}
			}
			if s == a {
				ms = 60
			}
			samplePath(s, now, ms, 0)
		}
		if p.active != before {
			reasons = append(reasons, p.switchReason)
		}
		if i == 7 {
			require.Same(t, a, p.active)
		}
	}
	require.Equal(t, []string{"quality", "load rollback"}, reasons)
}

func TestRelayTrialWithLossyDirect(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t, "", "", "", "")
		f.cfg.Automatic = true
		for i := range f.opts {
			f.opts[i].MaintenanceInterval = time.Hour
		}
		f.start()
		a, left, right, b := f.nodes[0], f.nodes[1], f.nodes[2], f.nodes[3]
		for _, peer := range []*Node{left, right, b} {
			connectPipe(t, a, peer)
		}
		synctest.Wait()
		a.mu.Lock()
		defer a.mu.Unlock()
		p := a.peers[b.id]
		p.active.lastIPTraffic = time.Now()
		for range pathDecisionRounds + 1 {
			samplePath(p.active, time.Now(), 60, 6)
		}
		l, r := a.peers[left.id].active, a.peers[right.id].active
		l.rtt, l.jitter = 50*time.Millisecond, 15*time.Millisecond
		r.rtt = 61 * time.Millisecond
		plan := a.alternateRelayLocked(b.id, time.Now())
		require.Equal(t, right.id, plan.via)
		require.Zero(t, a.alternateRelayLocked(b.id, time.Now().Add(time.Second)))
	})
}

func TestProbeLossSampleSize(t *testing.T) {
	p := newTestPaths(t, "udp", "tcp")
	a, b := p.active, p.sessions[1]
	now := time.Now()
	for _, sent := range []uint64{63, 64} {
		for range 6 {
			now = now.Add(2 * time.Second)
			a.updateProbeStatsLocked(now, 10*time.Millisecond, a.sent+sent, a.lost+2, true)
			a.n.reviewPathQualityLocked(p, a, now)
			samplePath(b, now, 12, 0)
		}
		require.Equal(t, sent == 64, p.active == b)
	}
}
