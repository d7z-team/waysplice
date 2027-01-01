package waysplice

import (
	"context"
	"crypto/rand"
	"errors"
	"slices"
	"sync"
	"time"

	"gopkg.d7z.net/waysplice/internal/protocol"
)

const (
	maxPathProbes      = 4
	pathIdleAfter      = time.Minute
	idleProbeInterval  = 10 * time.Second
	helloRetryInterval = introductionRefreshLead / 2
)

type scheduledProbe struct {
	*session
	ping, hello bool
	timeout     time.Duration
}

// The node lock protects both the batch and each session's probe schedule.
type probeBatch struct {
	pending       []scheduledProbe
	active        int
	rescan        bool
	automatic     bool
	introRevision uint64
	endpoints     []Endpoint
}

// Even a slow health probe must leave time to renew signed introductions.
func (p ProbeOptions) scanInterval() time.Duration {
	return min(p.Interval, helloRetryInterval)
}

// Keep the full budget for unmeasured links, retries and identity confirmation.
func (s *session) pingTimeout(limit time.Duration, confirm bool) time.Duration {
	if confirm || s.failures > 0 || s.rtt == 0 {
		return limit
	}
	return min(limit, max(time.Second, 4*(s.rtt+s.jitter)))
}

// Sample both sides of a comparison at the same cadence, including on resume.
func (paths *peerPaths) idle(now time.Time) bool {
	if now.Sub(paths.lastPathChange) < pathIdleAfter {
		return false
	}
	for _, s := range paths.sessions {
		if s.failures > 0 || s.comparison.wins > 0 || now.Sub(s.ipIdleSince()) < pathIdleAfter {
			return false
		}
	}
	return true
}

func (paths *peerPaths) hasRecentIPTraffic(now time.Time) bool {
	return slices.ContainsFunc(paths.sessions, func(s *session) bool {
		return now.Sub(s.lastIPTraffic) < pathIdleAfter
	})
}

func (s *session) recordIPTrafficLocked(now time.Time) {
	n := s.n
	resume := n.probes.automatic && now.Sub(s.lastIPTraffic) >= pathIdleAfter && n.peers[s.peer].idle(now)
	if s.lease != nil && !s.outgoing && s.lastIPTraffic.IsZero() && !n.o.Transport.HideEndpoints && len(n.transports) != 0 {
		paths := n.peers[s.peer]
		if paths.active == s && !paths.lastAlternateProbe.After(s.registeredAt) && s.pathModeLocked().allowsDynamicDirect() {
			n.scheduleAlternateLocked(s, now, reverseUDP)
		}
	}
	s.lastIPTraffic = now
	if s.lease != nil {
		s.lease.recordForwardLocked(now)
	}
	if resume {
		for _, path := range n.peers[s.peer].sessions {
			if now.Sub(path.lastProbe) >= n.o.Probe.Interval {
				n.requestProbeLocked(path, true)
			}
		}
	}
}

// RecheckUDPPaths refreshes observations and checks existing UDP paths after
// a host route change. Set ipv6 for IPv6 paths, or clear it for IPv4.
func (n *Node) RecheckUDPPaths(ipv6 bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.state != running {
		return
	}
	now := time.Now()
	for _, paths := range n.peers {
		for _, s := range paths.sessions {
			if s.q == nil || s.remoteEndpoint().Addr().Is6() != ipv6 {
				continue
			}
			// Failures on different uplinks do not form a streak.
			c := &s.streamCheck
			if !c.repairing && !now.Before(c.retryAfter) {
				c.failures, c.pending = 0, verifyStream
			}
			s.lastHello = time.Time{}
			n.requestProbeLocked(s, true)
		}
	}
}

func (n *Node) scanProbes() {
	// Listener and advertisement callbacks run outside the node lock.
	intro := n.localIntroduction(n.policy.Load())
	n.mu.Lock()
	defer n.mu.Unlock()
	// A policy reload can interrupt sampling without withdrawing any endpoint.
	if intro.Revision > n.probes.introRevision {
		n.probes.introRevision = intro.Revision
		if !slices.Equal(n.probes.endpoints, intro.Endpoints) {
			n.probes.endpoints = intro.Endpoints
			now := time.Now()
			for _, paths := range n.peers {
				paths.endpointsChanged(now)
			}
		}
	}
	n.probes.rescan = true
	n.dispatchProbesLocked()
}

// Registration, idle resume and collision detection can request work between scans.
// A full batch coalesces requests until the next slot becomes available.
func (n *Node) requestProbeLocked(s *session, ping bool) {
	if ping {
		// Keep the Ping due across batch rebuilds and an in-flight Hello.
		s.lastProbe = time.Time{}
	}
	if s.probing {
		return
	}
	if n.probes.active == maxPathProbes {
		n.probes.rescan = true
		return
	}
	n.probes.pending = append(n.probes.pending, scheduledProbe{session: s, ping: ping, hello: s.lastHello.IsZero()})
	n.dispatchProbesLocked()
}

func (n *Node) collectProbesLocked(now time.Time) {
	batch := &n.probes
	clear(batch.pending)
	batch.pending = batch.pending[:0]
	// Allow a late start in the preceding round without skipping a whole tick.
	slack := n.o.Probe.scanInterval() / 4
	revision := batch.introRevision
	for _, paths := range n.peers {
		idle := batch.automatic && paths.idle(now)
		for _, s := range paths.sessions {
			if s.probing {
				continue
			}
			interval := n.o.Probe.Interval
			if idle && now.Sub(s.lastCircuitTraffic) >= interval {
				interval = max(interval, idleProbeInterval)
			}
			ping := now.Sub(s.lastProbe) >= interval-slack
			hello := s.lastHello.IsZero() || s.q != nil && s.remoteEndpoint() != s.reportedEndpoint
			if revision != 0 && s.ackedRevision != revision {
				// Send changes immediately, but space retries of the same signed record.
				hello = hello || s.sentRevision < revision || now.Sub(s.lastHello) >= helloRetryInterval
			}
			if s.confirmProbe || ping || hello {
				batch.pending = append(batch.pending, scheduledProbe{session: s, ping: ping, hello: hello})
			}
		}
	}
	// Pop from the end so subsequent scans can reuse the whole buffer.
	slices.SortFunc(batch.pending, func(a, b scheduledProbe) int {
		if a.confirmProbe != b.confirmProbe {
			if a.confirmProbe {
				return 1
			}
			return -1
		}
		return b.lastProbe.Compare(a.lastProbe)
	})
}

func (n *Node) dispatchProbesLocked() {
	batch := &n.probes
	if n.state != running || batch.active == maxPathProbes {
		return
	}
	now := time.Now()
	if batch.rescan {
		n.collectProbesLocked(now)
		batch.rescan = false
	}
	for batch.active < maxPathProbes && len(batch.pending) > 0 {
		last := len(batch.pending) - 1
		work := batch.pending[last]
		s := work.session
		batch.pending[last] = scheduledProbe{}
		batch.pending = batch.pending[:last]
		if s.probing || !n.usableLocked(s) {
			continue
		}
		confirm := s.confirmProbe
		if confirm {
			c := n.conflicts[s.peer]
			work.ping = work.ping || c.keep == s.instance && c.confirmedAt.IsZero() && now.Before(c.confirmBy)
			s.confirmProbe = false
		}
		if !work.ping && !work.hello {
			continue
		}
		if work.ping {
			s.lastProbe = now
			work.timeout = s.pingTimeout(n.o.DialTimeout, confirm)
		}
		if work.hello {
			s.lastHello = now
		}
		batch.active++
		s.probing = true
		n.wg.Go(func() { n.runProbe(work) })
	}
}

func (n *Node) runProbe(work scheduledProbe) {
	s := work.session
	healthy := !work.ping || n.pingSession(s, work.timeout)
	if healthy && work.hello {
		n.exchangeHello(s)
	}

	n.mu.Lock()
	defer n.mu.Unlock()
	if healthy && work.ping && s.streamCheck.pending != noStreamCheck && n.usableLocked(s) {
		n.checkStreamLocked(s, work.timeout)
	}
	n.probes.active--
	s.probing = false
	if s.streamCheck.pending != noStreamCheck && healthy {
		s.lastProbe = time.Time{}
	}
	n.probes.rescan = n.probes.rescan || s.confirmProbe || s.lastProbe.IsZero() || s.lastHello.IsZero()
	n.dispatchProbesLocked()

	if !healthy || !work.ping || !n.usableLocked(s) {
		return
	}
	paths := n.peers[s.peer]
	now := time.Now()
	elapsed := now.Sub(paths.lastAlternateProbe)
	// Compare by division so long configured intervals cannot overflow.
	if elapsed < 5*time.Second || elapsed/5 < n.o.Probe.Interval && !paths.wantsCapacity(now) {
		return
	}
	idle := paths.idle(now)
	if idle && elapsed >= pathIdleAfter && (s.isKeepalivePeer() || s.isEntrypoint()) {
		n.probeIPv6Locked(paths, now)
	}
	transit := !paths.hasRecentIPTraffic(now) && slices.ContainsFunc(paths.sessions, func(leg *session) bool {
		return now.Sub(leg.lastCircuitTraffic) < pathIdleAfter
	})
	if transit {
		// Transit traffic alone only warrants checking for a missing direct backup.
		if len(paths.sessions) == 1 && (!idle || elapsed >= pathIdleAfter) {
			n.scheduleAlternateLocked(s, now, alternateDirect)
		}
		return
	}
	if !idle {
		n.scheduleAlternateLocked(s, now, alternatePaths)
	}
}

type alternateProbe uint8

const (
	alternatePaths alternateProbe = iota
	alternateDirect
	alternateIPv6
	reverseUDP
)

func (n *Node) scheduleAlternateLocked(s *session, now time.Time, probe alternateProbe) {
	paths := n.peers[s.peer]
	if paths.cancelRecovery != nil || paths.cancelAlternate != nil || n.attempts[s.peer] != nil ||
		len(n.alternateProbeSlots) >= cap(n.alternateProbeSlots)-1 {
		return
	}
	ctx, cancel := context.WithCancel(s.ctx)
	if n.tryTaskLocked(n.alternateProbeSlots, func() {
		defer cancel()
		if probe == alternatePaths {
			n.probeAlternatePaths(ctx, s.peer)
		} else {
			n.probeDirect(ctx, s.peer, probe)
		}
		n.mu.Lock()
		paths.cancelAlternate = nil
		n.mu.Unlock()
	}) {
		paths.cancelAlternate = cancel
		paths.lastAlternateProbe = now
	} else {
		cancel()
	}
}

func (s *session) ping(ctx context.Context) (protocol.Pong, error) {
	return s.echo(ctx, 8)
}

func (s *session) echo(ctx context.Context, size int) (protocol.Pong, error) {
	nonce := make(protocol.Raw, size)
	rand.Read(nonce)
	var pong protocol.Pong
	body, err := s.request(ctx, protocol.Op_PING, nonce, max(size, maxPingFrame)+pongOverhead)
	if err != nil {
		return pong, err
	}
	if pong.UnmarshalVTUnsafe(body) != nil || !slices.Equal(pong.Nonce, nonce) {
		return pong, errors.New("invalid ping response")
	}
	pong.Nonce = nil
	return pong, nil
}

// Both requests use the original deadline. Once a second stream is needed,
// the result only confirms liveness and cannot advance a quality comparison.
func probeRound(parent context.Context, timeout time.Duration, recheck bool, ping func(context.Context) (protocol.Pong, error)) (protocol.Pong, time.Duration, bool) {
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	start := time.Now()
	var timer *time.Timer
	var retry chan bool
	if recheck {
		retry = make(chan bool, 1)
		timer = time.AfterFunc(timeout-timeout/4, func() {
			_, err := ping(ctx)
			if err == nil {
				cancel()
			}
			retry <- err == nil
		})
	}
	pong, err := ping(ctx)
	if timer == nil || timer.Stop() {
		return pong, max(time.Since(start), time.Nanosecond), err == nil
	}
	if err == nil {
		cancel()
	}
	recovered := <-retry
	return protocol.Pong{}, 0, err == nil || recovered
}

func (n *Node) pingSession(s *session, timeout time.Duration) bool {
	s.refreshBudget()
	recheck := false
	if timeout >= time.Second {
		n.mu.Lock()
		now := time.Now()
		paths := n.peers[s.peer]
		_, conflict := n.conflicts[s.peer]
		if !conflict && paths != nil && paths.active == s && s.healthy() && s.rtt > 0 && s.rtt+s.jitter <= timeout/8 {
			recheck = slices.ContainsFunc(paths.sessions, func(b *session) bool {
				return !b.ipDegraded() && b.comparableBackupLocked(s, now)
			})
		}
		n.mu.Unlock()
	}
	at := time.Now()
	pong, rtt, success := probeRound(s.ctx, timeout, recheck, s.ping)
	var sent, lost uint64
	if s.q != nil {
		q := s.q.ConnectionStats()
		sent, lost = q.PacketsSent, q.PacketsLost
	}
	n.mu.Lock()
	if !n.usableLocked(s) {
		n.mu.Unlock()
		return false
	}
	now := time.Now()
	wasFailing := s.failures > 0
	// A pending Ping may have used the last ID. Count this round only once.
	if s.streamsExhausted.Load() {
		s.lastProbe = now
		success = false
	}
	s.updateStreamCheckLocked(now, success, pong.StreamProbe, lost)
	s.updateProbeStatsLocked(now, rtt, sent, lost, success)
	if c, ok := n.conflicts[s.peer]; ok && success && c.confirmedAt.IsZero() && !at.Before(c.since) && now.Before(c.confirmBy) && c.keep == s.instance {
		c.confirmedAt = now
		n.conflicts[s.peer] = c
	}
	paths := n.peers[s.peer]
	if success && rtt > 0 {
		if s.traffic.remote.Preferred != pong.Preferred && !s.outgoing && s.lease == nil && s.pathModeLocked() == Auto {
			paths.resetPreferenceHistory()
		}
		s.recordDeliveryLocked(paths, now, pong)
	}
	n.reviewPathQualityLocked(paths, s, now)
	if !success || rtt > 0 {
		n.reviewSplitLocked(paths, s, now)
	}
	degraded := s.ipDegraded()
	failures := s.failures
	if failures > 0 {
		n.startRecoveryLocked(paths, now)
	} else if paths.cancelRecovery != nil && paths.active != nil && paths.active.failures == 0 {
		paths.cancelRecovery()
	}
	port := n.port
	n.mu.Unlock()
	if (failures > 0 || wasFailing || degraded) && port != nil {
		port.handoffQueue(s.peer)
	}
	if failures >= n.o.Probe.FailureThreshold {
		s.close()
	}
	return failures == 0
}

// Recovery has its own budget. A slow physical dial or rendezvous must not
// hold up a circuit, and neither should consume a health probe slot.
func (n *Node) startRecoveryLocked(paths *peerPaths, now time.Time) {
	failed := paths.active
	if paths.cancelRecovery != nil || failed == nil || failed.failures == 0 || failed.failures >= n.o.Probe.FailureThreshold {
		return
	}
	demand := paths.hasRecentIPTraffic(now) || failed.isKeepalivePeer()
	if !demand && now.Sub(failed.lastCircuitTraffic) >= pathIdleAfter {
		return
	}
	peer := failed.peer
	mode := failed.pathModeLocked()
	// The accepting endpoint can open the same route in reverse without
	// colliding with the original circuit. It gets the first attempt.
	direct := mode.allowsDirect()
	relay := demand && mode.allowsRelay() && (failed.lease == nil || !failed.outgoing || failed.failures > 1)
	if !relay && !direct {
		return
	}
	ctx, cancel := context.WithCancel(failed.ctx)
	if !n.tryTaskLocked(n.alternateProbeSlots, func() {
		var wg sync.WaitGroup
		if direct && relay {
			wg.Go(func() { n.probeDirect(ctx, peer, alternateDirect) })
		} else if direct {
			n.probeDirect(ctx, peer, alternateDirect)
		}
		if relay && failed.lease != nil && !failed.outgoing {
			// Give the intermediate nodes one round to switch transports.
			select {
			case <-time.After(min(n.o.Probe.Interval, 2*time.Second)):
			case <-ctx.Done():
			}
		}
		if relay && ctx.Err() == nil {
			_ = n.dialRelay(ctx, peer, 1)
		}
		wg.Wait()
		cancel()
		n.mu.Lock()
		paths.cancelRecovery = nil
		n.mu.Unlock()
	}) {
		cancel()
		return
	}
	if paths.cancelAlternate != nil {
		paths.cancelAlternate()
	}
	paths.cancelRecovery = cancel
	paths.lastAlternateProbe = now
}

func (n *Node) probeAlternatePaths(ctx context.Context, peer PeerID) {
	n.probeDirect(ctx, peer, alternateDirect)
	if ctx.Err() != nil {
		return
	}
	n.mu.Lock()
	plan := n.alternateRelayLocked(peer, time.Now())
	n.mu.Unlock()
	var first *session
	if plan.via != (PeerID{}) {
		reply, _ := n.lookupTarget(ctx, lookupQuery{Target: &peer, Route: true, via: plan.via})
		plan.path, first = reply.path, reply.via
	}
	if plan.path != nil {
		_ = n.startCircuit(ctx, plan.path, true, first)
	} else if plan.backup {
		_ = n.dialRelay(ctx, peer, 1)
	}
}
