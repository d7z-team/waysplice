package waysplice

import (
	"crypto/rand"
	"errors"
	"slices"
	"time"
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
}

// The node lock protects both the batch and each session's probe schedule.
type probeBatch struct {
	pending      []scheduledProbe
	active       int
	rescan       bool
	automatic    bool
	introExpires time.Time
	endpoints    []Endpoint
}

// Even a slow health probe must leave time to renew signed introductions.
func (p ProbeOptions) scanInterval() time.Duration {
	return min(p.Interval, helloRetryInterval)
}

// Sample both sides of a comparison at the same cadence, including on resume.
func (paths *peerPaths) idle(now time.Time) bool {
	if paths.comparison.switchRounds > 0 || now.Sub(paths.lastPathChange) < pathIdleAfter {
		return false
	}
	for _, s := range paths.sessions {
		if s.failures > 0 || now.Sub(s.ipIdleSince()) < pathIdleAfter {
			return false
		}
	}
	return true
}

func (n *Node) scanProbes() {
	n.mu.Lock()
	connected := n.sessionCount > 0
	n.mu.Unlock()
	if !connected {
		return
	}
	// Listener and advertisement callbacks run outside the node lock.
	intro := n.localIntroduction(n.policy.Load())
	n.mu.Lock()
	defer n.mu.Unlock()
	n.probes.introExpires = intro.Expires
	if !slices.Equal(n.probes.endpoints, intro.Endpoints) {
		n.probes.endpoints = intro.Endpoints
		now := time.Now()
		for _, paths := range n.peers {
			paths.lastPathChange = now
		}
	}
	n.probes.rescan = true
	n.dispatchProbesLocked()
}

// Registration and collision detection request work on one known path.
// A full batch coalesces requests until the next slot becomes available.
func (n *Node) requestProbeLocked(s *session) {
	if s.probing {
		return // The active worker checks confirmProbe before releasing its slot.
	}
	if n.probes.active == maxPathProbes {
		n.probes.rescan = true
		return
	}
	n.probes.pending = append(n.probes.pending, scheduledProbe{session: s, hello: s.lastHello.IsZero()})
	n.dispatchProbesLocked()
}

func (n *Node) collectProbesLocked(now time.Time) {
	batch := &n.probes
	clear(batch.pending)
	batch.pending = batch.pending[:0]
	// Allow a late start in the preceding round without skipping a whole tick.
	slack := n.o.Probe.scanInterval() / 4
	issued := batch.introExpires.Add(-introductionLifetime)
	version := batch.introExpires.UnixNano()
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
			if !batch.introExpires.IsZero() && s.acknowledgedIntro.Load() != version {
				// Send changes immediately, but space retries of the same signed record.
				hello = hello || s.lastHello.Before(issued) || now.Sub(s.lastHello) >= helloRetryInterval
			}
			if s.confirmProbe || ping || hello {
				batch.pending = append(batch.pending, scheduledProbe{s, ping, hello})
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
		if s.confirmProbe {
			c := n.conflicts[s.peer]
			work.ping = work.ping || c.keep == s.instance && c.confirmedAt.IsZero() && now.Before(c.confirmBy)
			s.confirmProbe = false
		}
		if !work.ping && !work.hello {
			continue
		}
		if work.ping {
			s.lastProbe = now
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
	healthy := !work.ping || n.pingSession(s)
	if healthy && work.hello {
		n.exchangeAdvert(s)
	}

	n.mu.Lock()
	defer n.mu.Unlock()
	if work.ping && n.usableLocked(s) {
		paths := n.peers[s.peer]
		now := time.Now()
		elapsed := now.Sub(paths.lastAlternateProbe)
		// Compare by division so very long configured intervals cannot overflow.
		due := elapsed >= 5*time.Second && elapsed/5 >= n.o.Probe.Interval
		if s.failures == 1 {
			due = elapsed >= n.o.Probe.Interval
		}
		if due && !paths.idle(now) && n.tryTaskLocked(n.alternateProbeSlots, func() { n.probeAlternatePaths(s.peer) }) {
			paths.lastAlternateProbe = now
		}
	}
	n.probes.active--
	s.probing = false
	// A collision during an exchange needs a fresh ping after it.
	n.probes.rescan = n.probes.rescan || s.confirmProbe
	n.dispatchProbesLocked()
}

func (n *Node) pingSession(s *session) bool {
	s.refreshBudget()
	var nonce [8]byte
	rand.Read(nonce[:])
	at := time.Now()
	b, err := s.request(s.ctx, opPing, nonce[:], 8)
	rtt := time.Since(at)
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
	if sent > s.sent {
		var loss float64
		if lost > s.lost {
			loss = min(1.0, float64(lost-s.lost)/float64(sent-s.sent))
		}
		s.loss = (s.loss + loss) / 2
	}
	s.sent, s.lost = sent, lost
	if err != nil || !slices.Equal(b, nonce[:]) {
		s.failures++
	} else {
		s.failures = 0
		s.lastAlive = now
		if s.rtt != 0 {
			s.jitter = (3*s.jitter + (rtt - s.rtt).Abs()) / 4
			s.rtt = (3*s.rtt + rtt) / 4
		} else {
			s.rtt = rtt
		}
		if c, ok := n.conflicts[s.peer]; ok && c.confirmedAt.IsZero() && !at.Before(c.since) && now.Before(c.confirmBy) && c.keep == s.instance {
			c.confirmedAt = now
			n.conflicts[s.peer] = c
		}
	}
	paths := n.peers[s.peer]
	if len(paths.sessions) > 1 {
		paths.recordProbe(n.pathCandidatesLocked(paths, false, nil), s, rtt)
	}
	failures := s.failures
	n.mu.Unlock()
	if failures >= n.o.Probe.FailureThreshold {
		s.close()
	}
	return failures == 0
}

func (n *Node) probeAlternatePaths(peer PeerID) {
	n.mu.Lock()
	paths := n.peers[peer]
	if paths == nil {
		n.mu.Unlock()
		return
	}
	start := paths.nextEndpoint
	allowDirect := n.peerPathModeLocked(peer).allowsDirect()
	var eps []Endpoint
	if allowDirect {
		eps = n.endpointsLocked(peer)
	}
	direct := n.preferredSessionLocked(paths, true, nil)
	failed := direct != nil && direct.failures > 0
	n.mu.Unlock()

	// A healthy inbound TCP connection covers the sole listener at that IP,
	// even when UDP is preferred. Multiple listeners can be distinct paths.
	tcpListeners := make(map[int]int)
	for _, ep := range eps {
		if ep.Network == "tcp" {
			tcpListeners[ep.Address.Addr().BitLen()]++
		}
	}
	var hadCandidate bool
	for i := range eps {
		index := (start + i) % len(eps)
		ep := eps[index]
		ip := ep.Address.Addr()
		if ep.Network == "udp" && n.transports[ip.Is6()] == nil {
			continue
		}
		n.mu.Lock()
		matched, outgoing := n.directEndpointLocked(peer, ep, false)
		covered := matched != nil || !failed && outgoing >= maxDirectPerFamily
		if !covered && ep.Network == "tcp" && tcpListeners[ip.BitLen()] == 1 {
			covered = slices.ContainsFunc(paths.sessions, func(s *session) bool {
				return s.kind == "tcp" && !s.outgoing && s.endpoint.Addr() == ip &&
					s.failures == 0 && !s.closed.Load() && n.sessionAllowedLocked(s)
			})
		}
		if covered {
			n.mu.Unlock()
			continue
		}
		paths.nextEndpoint = (index + 1) % len(eps)
		n.mu.Unlock()
		hadCandidate = true
		_, err := n.dialEndpoint(n.ctx, peer, ep, false)
		if err == errOutboundEndpointDenied {
			continue
		}
		if ep.Network == "udp" && err != nil && !errors.Is(err, ErrPathPolicy) {
			n.retryUDPAfterRendezvous(peer, ep, eps)
		}
		break
	}
	if !hadCandidate && allowDirect && direct == nil {
		_, _ = n.dialDirect(n.ctx, peer)
	}
	n.mu.Lock()
	trial, fallback := n.alternateRelayLocked(peer, time.Now())
	n.mu.Unlock()
	if trial != nil {
		_ = n.startCircuit(trial, true)
	} else if fallback {
		_ = n.dialRelay(peer, 1)
	}
}

// Prefer a newly learned NAT mapping. The failed endpoint may also work once
// both peers have opened their UDP filters.
func (n *Node) retryUDPAfterRendezvous(peer PeerID, failed Endpoint, previous []Endpoint) {
	if !n.rendezvous(n.ctx, peer).answered {
		return
	}
	n.mu.Lock()
	updated := n.endpointsLocked(peer)
	n.mu.Unlock()
	var retry Endpoint
	for _, ep := range updated {
		if n.outboundUDP(ep) == nil {
			continue
		}
		if !slices.Contains(previous, ep) {
			retry = ep
			break
		}
		if ep == failed {
			retry = ep
		}
	}
	if retry.Valid() {
		_, _ = n.dialEndpoint(n.ctx, peer, retry, false)
	}
}
