package waysplice

import (
	"cmp"
	"maps"
	"time"

	"gopkg.d7z.net/waysplice/internal/protocol"
)

const (
	minSplitRate   = 128 << 10 // bytes per second
	minStripeBytes = 128 << 10
	maxPacingDelay = 200 * time.Millisecond
)

// Probe samples and packet placement share Node.mu. QUIC counters cover
// the whole connection, whereas Pong counts only the inner IP traffic.
type pathTraffic struct {
	received, remote             protocol.Pong
	sentPackets, sentBytes       uint64
	sampledPackets, sampledBytes uint64
	sampledAt, writeStarted      time.Time
	retryAfter                   time.Time
	baseRTT                      time.Duration
	striped                      uint64
	sendRate, deliveryRate       uint64
	busy, impaired, writeFailed  bool
	degradation                  string
}

func (s *session) ipDegraded() bool { return !s.traffic.retryAfter.IsZero() }

func (s *session) writeStalled(now time.Time) bool {
	return !s.traffic.writeStarted.IsZero() && now.Sub(s.traffic.writeStarted) > max(250*time.Millisecond, 4*(s.rtt+s.jitter))
}

func (s *session) recordDeliveryLocked(paths *peerPaths, now time.Time, pong protocol.Pong) {
	d := &s.traffic
	elapsed := now.Sub(cmp.Or(d.sampledAt, s.registeredAt))
	if elapsed <= 0 {
		return
	}
	sent := d.sentPackets - d.sampledPackets
	if sent == 0 && s.rtt > 0 {
		d.baseRTT = s.rtt
	}
	// Policy drops still reached the remote node.
	arrivals := (pong.Packets - d.remote.Packets) + (pong.Dropped - d.remote.Dropped)
	d.sendRate = uint64(float64(d.sentBytes-d.sampledBytes) / elapsed.Seconds())
	d.deliveryRate = uint64(float64(pong.BytesReceived-d.remote.BytesReceived) / elapsed.Seconds())
	d.sampledAt, d.sampledPackets, d.sampledBytes = now, d.sentPackets, d.sentBytes
	if split := paths.split; split != nil && split.stripingStarted && !split.flowOnly && (s == paths.active || s == split.secondary) {
		// A reliable second circuit may buffer data long before a write blocks.
		behind := s == split.secondary && sent >= 32 && arrivals < sent-sent/4
		if behind || pong.ReorderTimeouts != d.remote.ReorderTimeouts {
			split.flowOnly = true
			split.ready = [2]time.Time{}
		}
	}
	d.remote = pong
	busy := d.sendRate >= minSplitRate
	if busy && d.busy {
		paths.demandUntil = now.Add(3 * s.n.o.Probe.Interval)
	}
	d.busy = busy

	// A Ping can overtake data in flight. Require two poor samples.
	udpLoss := s.q != nil && (arrivals < sent-sent/8 || s.windowLoss >= 0.08)
	impaired := sent >= 64 && (arrivals == 0 || udpLoss)
	switch {
	case s.writeStalled(now):
		s.degradeIPLocked(paths, now, "write stalled")
	case impaired && d.impaired:
		s.degradeIPLocked(paths, now, "delivery")
	}
	d.impaired = impaired
}

// Data congestion does not invalidate control traffic on this session.
func (s *session) degradeIPLocked(paths *peerPaths, now time.Time, reason string) {
	s.traffic.degradation = reason
	n := s.n
	first := !s.ipDegraded()
	s.traffic.retryAfter = now.Add(pathHoldDown)
	if paths.active == s || paths.isSecondary(s) {
		paths.split = nil
	}
	if paths.active != s {
		return
	}
	paths.selectPath(n.pathCandidatesLocked(paths, false, nil).preferred(s), now, reason)
	if first && paths.active == s {
		if s.q != nil {
			// A previous round may have put the advertised TCP listener on cooldown.
			paths.resetDirectProbes()
		}
		n.scheduleAlternateLocked(s, now, alternatePaths)
	}
}

type pathSplit struct {
	secondary       *session
	baseline        uint64
	checked         time.Time
	misses          int
	flowOnly        bool
	firstCheck      time.Time
	stripingStarted bool
	flows           map[flowKey]*pathFlow
	ready           [2]time.Time
	rate            [2]uint64
}

func (paths *peerPaths) wantsCapacity(now time.Time) bool {
	return paths.split == nil && now.Before(paths.demandUntil) && !now.Before(paths.splitRetryAfter)
}

func (paths *peerPaths) isSecondary(s *session) bool {
	return paths.split != nil && paths.split.secondary == s
}

type pathFlow struct {
	lane        int
	last, since time.Time
	bytes       uint64
	run         uint64
	sequence    uint32
}

// Different transports to the same host and circuits sharing a relay
// compete for the same capacity. Hidden bottlenecks are tested under load.
func (n *Node) canSplitLocked(primary, secondary *session) bool {
	if primary == secondary || !secondary.healthy() || secondary.rtt == 0 || !secondary.sharesBinding(primary) ||
		secondary.closed.Load() || !n.sessionAllowedLocked(secondary) {
		return false
	}
	switch {
	case primary.lease == nil && secondary.lease == nil:
		return primary.remoteEndpoint().Addr() != secondary.remoteEndpoint().Addr()
	case primary.lease != nil && secondary.lease != nil:
		return !shareRelay(primary.path, secondary.path)
	default:
		return n.peerPathModeLocked(primary.peer) == Auto
	}
}

func (n *Node) reviewDataPathsLocked(paths *peerPaths, measured *session, now time.Time) {
	a := paths.active
	if !a.healthy() || !now.Before(paths.demandUntil) || !n.usableLocked(a) {
		paths.split = nil
		return
	}
	if split := paths.split; split != nil {
		b := split.secondary
		if !n.canSplitLocked(a, b) {
			paths.split = nil
			return
		}
		if !a.traffic.sampledAt.After(split.checked) || !b.traffic.sampledAt.After(split.checked) {
			return
		}
		split.checked = now
		maps.DeleteFunc(split.flows, func(_ flowKey, f *pathFlow) bool { return now.Sub(f.last) > pathIdleAfter })
		rate := a.traffic.deliveryRate + b.traffic.deliveryRate
		for i, s := range []*session{a, b} {
			if r := s.traffic.deliveryRate; r != 0 && s.traffic.sendRate >= split.rate[i]/2 {
				split.rate[i] = (3*split.rate[i] + r) / 4
			}
		}
		if rate >= minSplitRate {
			paths.demandUntil = now.Add(3 * n.o.Probe.Interval)
		}
		if a.traffic.deliveryRate == 0 || b.traffic.deliveryRate == 0 || rate < split.baseline+split.baseline/10 {
			split.misses++
			if split.misses >= pathDecisionRounds {
				paths.split = nil
				paths.lastSecondary = b
				paths.splitRetryAfter = now.Add(pathHoldDown)
			}
		} else {
			split.misses = 0
		}
		return
	}
	if now.Before(paths.splitRetryAfter) || a.rtt == 0 || a.traffic.deliveryRate < minSplitRate || a != measured {
		return
	}
	var best *session
	for _, b := range paths.sessions {
		if !n.canSplitLocked(a, b) {
			continue
		}
		if best == nil || b.healthCost() < best.healthCost() {
			best = b
		}
	}
	if best != nil {
		rate := a.traffic.deliveryRate
		paths.split = &pathSplit{
			secondary: best, baseline: rate, checked: now,
			rate: [2]uint64{rate, rate}, flows: make(map[flowKey]*pathFlow),
		}
	}
}

func (n *Node) assignPacketLocked(paths *peerPaths, q *ipQueue, pkt *outboundPacket, now time.Time) *session {
	split := paths.split
	primary, secondary := paths.active, split.secondary
	size := len(pkt.payload())
	if !primary.healthy() || !secondary.healthy() || size > min(primary.remoteIPLimit, secondary.remoteIPLimit) {
		return primary
	}
	key := packetFlow(pkt.innerPacket, pkt.payload())
	if key.protocol != 6 && key.protocol != 17 || key.ports == 0 {
		return primary
	}
	flow := split.flows[key]
	if flow == nil {
		if len(split.flows) >= maxPortQueue {
			return primary
		}
		flow = &pathFlow{}
		split.flows[key] = flow
	}
	gap := flow.last.IsZero() || now.Sub(flow.last) > max(50*time.Millisecond, primary.rtt, secondary.rtt)
	if gap {
		*flow = pathFlow{since: now}
	}
	flow.last = now

	// An existing bulk TCP flow should finish its unsequenced prefix on the primary.
	choose := gap && (key.protocol != 6 || len(split.flows) > 1)
	if key.protocol == 6 {
		if now.Sub(flow.since) > time.Second {
			if flow.bytes < minStripeBytes {
				flow.run, flow.sequence = 0, 0
			}
			flow.bytes, flow.since = 0, now
		}
		flow.bytes += uint64(size)
		bulk := flow.bytes >= minStripeBytes || flow.run != 0
		if bulk && !split.flowOnly && primary.kind == secondary.kind &&
			(primary.unloadedRTT()-secondary.unloadedRTT()).Abs() < reorderWait/2 {
			if flow.sequence == 0 {
				n.nextStripeID++
				flow.run = n.nextStripeID
			}
			pkt.run, pkt.sequence = flow.run, flow.sequence
			flow.sequence++
			choose = true
		} else if flow.run != 0 {
			flow.lane, flow.run, flow.sequence = 0, 0, 0
		}
	}
	return paths.schedulePacket(q, pkt, flow, choose)
}

func (s *session) unloadedRTT() time.Duration {
	return cmp.Or(s.traffic.baseRTT, s.rtt)
}

// Pace striped traffic so a burst cannot overrun the receiver's reorder window.
func (paths *peerPaths) schedulePacket(q *ipQueue, pkt *outboundPacket, flow *pathFlow, choose bool) *session {
	split := paths.split
	targets := [2]*session{paths.active, split.secondary}
	now := flow.last
	striped := pkt.run != 0
	if striped && !split.stripingStarted {
		split.stripingStarted = true
		// Align the first burst with the tail already in flight on the original circuit.
		ready := now
		d := &paths.active.traffic
		if paths.active.lease != nil && d.sentBytes >= d.remote.BytesReceived && d.remote.Dropped == 0 {
			pending := d.sentBytes - d.remote.BytesReceived + uint64(q.queuedBytes(paths.active))
			backlog := time.Duration(float64(pending)/float64(split.baseline)*float64(time.Second)) - now.Sub(d.sampledAt)
			ready = now.Add(max(0, min(backlog, maxPacingDelay)))
		}
		split.ready = [2]time.Time{ready, ready}
		split.firstCheck = ready.Add(5 * reorderWait)
		q.burstUntil = split.firstCheck
	}

	var finish, earliest time.Time
	for i, s := range targets {
		if !choose && i != flow.lane {
			continue
		}
		rate := max(uint64(minSplitRate), split.rate[i])
		delay := s.rtt/2 + s.jitter
		wait := max(0, split.ready[i].Sub(now))
		if striped {
			// Leave headroom for return traffic sharing a relay's rate limit.
			rate = min(rate, split.baseline-split.baseline/16)
			delay = s.unloadedRTT() / 2
		} else {
			backlog := time.Duration(uint64(q.queuedBytes(s)) * uint64(time.Second) / rate)
			wait = max(wait, backlog)
		}
		cost := time.Duration(uint64(len(pkt.payload())) * uint64(time.Second) / rate)
		end := now.Add(wait + cost)
		if eta := end.Add(delay); earliest.IsZero() || eta.Before(earliest) {
			finish, earliest, flow.lane = end, eta, i
		}
	}
	if finish.Sub(now) > maxPacingDelay {
		finish = now.Add(maxPacingDelay)
	}
	split.ready[flow.lane] = finish
	if striped {
		pkt.releaseAt = finish.Add(-3 * time.Millisecond)
	}
	return targets[flow.lane]
}

func (s *session) finishIPWrite(pkt *outboundPacket, err error) {
	n := s.n
	n.mu.Lock()
	defer n.mu.Unlock()
	s.traffic.writeStarted = time.Time{}
	if err != nil {
		return
	}
	s.traffic.writeFailed = false
	s.traffic.sentPackets++
	s.traffic.sentBytes += uint64(len(pkt.payload()))
	if pkt.run == 0 {
		return
	}
	s.traffic.striped++
	// One early sample catches a slow second link before the regular probe.
	paths := n.peers[s.peer]
	if paths == nil || paths.split == nil {
		return
	}
	split := paths.split
	if !split.firstCheck.IsZero() && time.Now().After(split.firstCheck) {
		split.firstCheck = time.Time{}
		n.requestProbeLocked(paths.active, true)
		n.requestProbeLocked(split.secondary, true)
	}
}
