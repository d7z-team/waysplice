package waysplice

import (
	"slices"
	"time"
)

const (
	pathHoldDown       = 30 * time.Second
	pathDecisionRounds = 3
)

func pathMargin(cost time.Duration) time.Duration {
	return max(5*time.Millisecond, cost/5)
}

func significantGain(current, candidate time.Duration) bool {
	return current-candidate >= pathMargin(current)
}

func qualityCost(rtt, jitter time.Duration, loss float64) time.Duration {
	return rtt + 2*jitter + time.Duration(float64(500*time.Millisecond)*loss)
}

func (s *session) smoothedCost() time.Duration {
	return qualityCost(s.rtt, s.jitter, s.loss)
}

type pathSample struct {
	at          time.Time
	rtt, cost   time.Duration
	consecutive bool
}

type pathComparison struct {
	paired              uint64
	pending             bool
	wins, standbyRounds int
}

func (s *session) measuredRecently(now time.Time) bool {
	if s.sample.at.IsZero() {
		return false
	}
	interval := s.n.o.Probe.Interval
	if s.n.probes.automatic && now.Sub(s.ipIdleSince()) >= pathIdleAfter {
		paths := s.n.peers[s.peer]
		if paths != nil && paths.active != nil && now.Sub(paths.active.ipIdleSince()) >= pathIdleAfter && now.Sub(paths.lastPathChange) >= pathIdleAfter {
			interval = max(interval, idleProbeInterval)
		}
	}
	return now.Sub(s.sample.at)/2 < interval
}

func (s *session) updateProbeStatsLocked(now time.Time, rtt time.Duration, sent, lost uint64, success bool) {
	// A liveness-only reply closes the QUIC window without scoring it.
	s.windowLoss = 0
	if (!success || rtt > 0) && sent > s.sent {
		if sent-s.sent >= 64 && lost > s.lost {
			s.windowLoss = min(1.0, float64(lost-s.lost)/float64(sent-s.sent))
		}
		s.loss = (s.loss + s.windowLoss) / 2
	}
	s.sent, s.lost = sent, lost
	if success {
		s.failures = 0
		s.lastProbeSuccess = now
	} else {
		s.failures++
	}
	if !success || rtt == 0 {
		s.sample = pathSample{}
		s.poorRounds = 0
		if s.lease != nil {
			s.lease.slowRounds = 0
		}
		return
	}
	if s.ipDegraded() && !now.Before(s.traffic.retryAfter) {
		s.traffic.retryAfter = time.Time{}
	}
	var jitter time.Duration
	consecutive := s.measuredRecently(now)
	if consecutive {
		jitter = (rtt - s.sample.rtt).Abs()
	} else {
		s.poorRounds = 0
	}
	s.sample = pathSample{at: now, rtt: rtt, cost: qualityCost(rtt, jitter, s.windowLoss), consecutive: consecutive}
	if s.rtt != 0 {
		s.jitter = (3*s.jitter + (rtt - s.rtt).Abs()) / 4
		s.rtt = (3*s.rtt + rtt) / 4
	} else {
		s.rtt = rtt
	}
	if significantGain(s.smoothedCost(), s.rtt) && significantGain(s.sample.cost, rtt) {
		s.poorRounds++
	} else {
		s.poorRounds = 0
	}
	if l := s.lease; l != nil && !s.outgoing {
		if !consecutive {
			l.slowRounds = 0
		}
		if l.baseline == 0 || s.rtt < l.baseline {
			l.baseline = s.rtt
		}
		if rtt-l.baseline >= pathMargin(l.baseline) {
			l.slowRounds++
		} else {
			l.slowRounds = 0
		}
	}
}

// A recovering entry can build a probe history during its delivery cooldown.
func (s *session) comparableBackupLocked(primary *session, now time.Time) bool {
	return s != primary && s.failures == 0 && s.sharesBinding(primary) && s.measuredRecently(now) &&
		!s.closed.Load() && s.n.sessionAllowedLocked(s)
}

func comparableRates(a, b uint64) bool {
	return max(a, b)-min(a, b) <= min(a, b)
}

type pathLoad struct {
	rate           uint64
	costs          [pathDecisionRounds]time.Duration
	count, changed int

	// During a trial, previous is the rollback path. After a failed trial
	// retain the offer so equivalent unloaded paths cannot take turns.
	previous        *session
	baseline, offer time.Duration
}

func (paths *peerPaths) resetLoad() {
	paths.load = pathLoad{}
	for _, s := range paths.sessions {
		s.loadedCost = 0
	}
}

// QUIC can keep the session and its packet counters across a NAT rebind.
// Only measurements from the new endpoint describe the current path.
func (paths *peerPaths) pathMigrated(s *session, now time.Time) {
	paths.endpointsChanged(now)
	s.streamCheck = streamCheck{}
	s.traffic.sentLarge = false
	s.traffic.remote.StreamProbe = 0
	if s == paths.active {
		paths.resetComparisons()
	}
	if s == paths.active || s == paths.load.previous {
		paths.resetLoad()
	}
	if s == paths.active || paths.isSecondary(s) {
		paths.stopSplit("endpoint changed")
		paths.capacity = capacityDemand{}
	}
	s.comparison = pathComparison{}
	s.sample = pathSample{}
	s.rtt, s.jitter, s.loadedCost = 0, 0, 0
	s.loss, s.windowLoss, s.poorRounds = 0, 0, 0
	s.traffic.baseRTT, s.traffic.impaired = 0, false
	s.traffic.remote.Preferred = false
}

func (paths *peerPaths) observeLoadLocked(now time.Time) {
	primary, load := paths.active, &paths.load
	if paths.split != nil {
		load.count = 0
		return
	}
	rate := max(primary.traffic.sendRate, paths.capacity.offeredRate)
	if load.rate != 0 && !comparableRates(rate, load.rate) {
		load.changed++
		idle := rate == 0 && now.Sub(primary.ipIdleSince()) >= pathIdleAfter
		if !idle && load.changed < pathDecisionRounds {
			return
		}
		paths.resetLoad()
	}
	if rate == 0 {
		return
	}
	load.changed = 0
	if load.rate == 0 {
		load.rate = rate
	}
	load.costs[load.count%len(load.costs)] = primary.sample.cost
	load.count++
	if load.count < len(load.costs) {
		return
	}
	costs := load.costs
	slices.Sort(costs[:])
	primary.loadedCost = costs[len(costs)/2]
	old := load.previous
	if old == nil {
		return
	}
	load.previous = nil
	if significantGain(load.baseline, primary.loadedCost) {
		load.baseline, load.offer = 0, 0
		return
	}
	baseline, offer := load.baseline, load.offer
	if significantGain(primary.loadedCost, max(baseline, old.sample.cost)) && !old.ipDegraded() && old.comparableBackupLocked(primary, now) {
		paths.selectPath(old, now, switchRollback)
	}
	load.baseline, load.offer = min(baseline, primary.loadedCost), offer
}

func (paths *peerPaths) resetComparisons() {
	paths.probeRound = 0
	for _, s := range paths.sessions {
		s.comparison = pathComparison{}
	}
}

// Pending comparisons and load rollbacks belong to the previous preference group.
func (paths *peerPaths) resetPreferenceHistory() {
	paths.resetComparisons()
	paths.resetLoad()
}

func (paths *peerPaths) candidateLeads(s *session, mode PathMode) bool {
	primary := paths.active
	if preference := s.preference(mode); preference != primary.preference(mode) {
		return preference != ""
	}
	if s.ipDegraded() {
		return false
	}
	current, smoothed := max(s.sample.cost, s.loadedCost), max(s.smoothedCost(), s.loadedCost)
	if !significantGain(primary.sample.cost, current) || !significantGain(primary.smoothedCost(), smoothed) {
		return false
	}
	load := &paths.load
	if load.offer == 0 || load.previous != nil {
		return true
	}
	improved := significantGain(load.offer, max(current, smoothed))
	degraded := significantGain(min(primary.sample.cost, primary.smoothedCost()), load.baseline)
	return improved || degraded
}

// A candidate consumes each primary sample once. Extra replies replace the
// pending observation for the next pair, even when probes finish out of order.
func (paths *peerPaths) pairSamplesLocked(s *session, mode PathMode, now time.Time) {
	primary, c := paths.active, &s.comparison
	if !s.comparableBackupLocked(primary, now) {
		*c = pathComparison{}
		return
	}
	if c.paired+1 != paths.probeRound || !primary.sample.consecutive || c.pending && !s.sample.consecutive {
		c.wins, c.standbyRounds = 0, 0
	}
	if !c.pending {
		return
	}
	c.paired, c.pending = paths.probeRound, false
	if paths.candidateLeads(s, mode) {
		c.wins++
		c.standbyRounds = 0
	} else {
		c.wins = 0
		c.standbyRounds++
	}
}

func (n *Node) reviewPathQualityLocked(paths *peerPaths, measured *session, now time.Time) {
	primary := paths.active
	n.ensureActiveLocked(paths, now, "failover")
	if primary != paths.active || primary == nil {
		return
	}
	valid := measured.failures == 0 && !measured.sample.at.IsZero()
	mode := primary.pathModeLocked()
	if measured == primary {
		if !valid || measured.ipDegraded() {
			paths.resetComparisons()
			return
		}
		paths.observeLoadLocked(now)
		if paths.active != primary {
			return
		}
		paths.probeRound++
		for _, s := range paths.sessions {
			if s != primary {
				paths.pairSamplesLocked(s, mode, now)
			}
		}
	} else {
		c := &measured.comparison
		c.pending = valid
		if paths.probeRound == 0 || !primary.measuredRecently(now) {
			*c = pathComparison{pending: valid}
			return
		}
		if c.paired == paths.probeRound {
			// A second reply cannot earn another win, but it can invalidate
			// a lead while other contenders are still being measured.
			if !valid || c.wins > 0 && !paths.candidateLeads(measured, mode) {
				*c = pathComparison{paired: paths.probeRound, pending: valid}
			}
			return
		}
		contender := c.wins > 0
		paths.pairSamplesLocked(measured, mode, now)
		if !contender {
			return
		}
	}
	if paths.load.previous == nil && now.Sub(paths.lastSwitch) >= pathHoldDown {
		paths.selectChallengerLocked(mode, now)
	}
}

func (paths *peerPaths) selectChallengerLocked(mode PathMode, now time.Time) {
	primary := paths.active
	var best *session
	var bestCost time.Duration
	var preference string
	waiting := false
	for _, s := range paths.sessions {
		c := s.comparison
		if c.wins == 0 || now.Before(s.traffic.retryAfter) || !s.comparableBackupLocked(primary, now) {
			continue
		}
		// A quality switch between fallbacks would restart the hold-down
		// while a preferred path is already winning consecutive rounds.
		if pref := s.preference(mode); pref != preference {
			if pref == "" {
				continue
			}
			preference, best, waiting = pref, nil, false
		}
		if c.paired != paths.probeRound {
			waiting = waiting || c.wins >= pathDecisionRounds-1
			continue
		}
		if c.wins < pathDecisionRounds || s.ipDegraded() {
			continue
		}
		cost := max(s.smoothedCost(), s.loadedCost)
		if best == nil || cost < bestCost {
			best, bestCost = s, cost
		}
	}
	if waiting || best == nil {
		return
	}
	reason := switchQuality
	if preference != "" && primary.preference(mode) == "" {
		reason = preference + " preference"
	}
	verify := reason == switchQuality && paths.load.count >= pathDecisionRounds && paths.load.changed == 0
	paths.selectPath(best, now, reason)
	if verify {
		paths.load.previous, paths.load.baseline, paths.load.offer = primary, primary.loadedCost, bestCost
	}
}
