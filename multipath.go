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
	pacingSlack    = 3 * time.Millisecond
)

// Probe samples and packet placement share Node.mu. QUIC counters cover
// the whole connection, whereas Pong counts only the inner IP traffic.
type pathTraffic struct {
	received, remote                              protocol.Pong
	sentPackets, sentBytes                        uint64
	sampledPackets, sampledBytes, sampledReceived uint64
	sampledAt, writeStarted                       time.Time
	retryAfter                                    time.Time
	baseRTT                                       time.Duration
	striped                                       uint64
	sendRate, receiveRate, deliveryRate           uint64
	sentLarge, impaired, writeFailed              bool
	degradation                                   string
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
	d.receiveRate = uint64(float64(d.received.BytesReceived-d.sampledReceived) / elapsed.Seconds())
	d.sampledReceived = d.received.BytesReceived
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
	behind := arrivals < sent-sent/8
	if paths.active == s {
		demand := &paths.capacity
		demand.offeredRate = uint64(float64(demand.offeredBytes) / elapsed.Seconds())
		demand.offeredBytes = 0
		if paths.split == nil {
			limit := uint64(s.n.policy.Load().members[s.n.id].BytesPerSecond)
			demand.measurePressure(s, limit, sent >= 64 && behind)
		}
	}

	// A Ping can overtake data in flight. Require two poor samples.
	udpLoss := s.q != nil && (behind || s.windowLoss >= 0.08)
	impaired := sent >= 64 && (arrivals == 0 || udpLoss)
	if impaired && d.impaired {
		s.requestStreamCheckLocked(failedTransfer)
	} else if d.sentLarge && arrivals == 0 {
		s.requestStreamCheckLocked(verifyStream)
	}
	d.sentLarge = false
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
		paths.stopSplit(reason)
	}
	if paths.active != s {
		return
	}
	n.ensureActiveLocked(paths, now, reason)
	if first && paths.active == s && !s.streamCheck.repairing {
		if s.q != nil {
			// A previous round may have put the advertised TCP listener on cooldown.
			paths.resetDirectProbes()
		}
		n.scheduleAlternateLocked(s, now, alternatePaths)
	}
}

// Demand covers all traffic offered to the peer. Delivery is measured per path.
type capacityDemand struct {
	offeredBytes, offeredRate uint64
	firstFlow                 flowKey
	multiple, queued          bool
	backlogSince              time.Time

	pressureRounds int
	singleTCP      bool
	flows          map[flowKey]*pathFlow

	failedRate  uint64
	failedCost  time.Duration
	rateChanges int
}

func (d *capacityDemand) measurePressure(s *session, limit uint64, behind bool) {
	t := &s.traffic
	delayed := t.baseRTT > 0 && significantGain(s.rtt, t.baseRTT)
	shaped := limit != 0 && (t.sendRate >= limit-limit/10 || d.offeredRate >= limit)
	pressure := t.sendRate >= minSplitRate && !shaped && (delayed || behind || limit == 0 && d.queued)
	if pressure && (d.multiple || d.firstFlow.protocol == 6) {
		d.pressureRounds++
		d.singleTCP = !d.multiple
		// Track hot flows before admission so starting a split cannot move them.
		if d.flows == nil {
			d.flows = make(map[flowKey]*pathFlow)
		} else if len(d.flows) >= maxPortQueue {
			maps.DeleteFunc(d.flows, func(_ flowKey, f *pathFlow) bool { return t.sampledAt.Sub(f.last) > pathIdleAfter })
		}
	} else {
		d.pressureRounds = 0
		d.flows = nil
	}
	d.firstFlow, d.multiple, d.queued = flowKey{}, false, false
	d.backlogSince = time.Time{}
	if d.failedRate == 0 || comparableRates(d.offeredRate, d.failedRate) {
		d.rateChanges = 0
		return
	}
	d.rateChanges++
	if d.rateChanges >= pathDecisionRounds {
		d.failedRate, d.failedCost = 0, 0
	}
}

const (
	splitTrial    = "trial"
	splitActive   = "active"
	splitDraining = "draining"
)

type pathSplit struct {
	secondary            *session
	baseline             uint64
	checked              time.Time
	misses, gains, quiet int
	state                string
	flowOnly             bool
	firstCheck           time.Time
	stripingStarted      bool
	ready                [2]time.Time
	rate                 [2]uint64
}

func (paths *peerPaths) wantsCapacity(now time.Time) bool {
	if paths.split != nil || paths.load.previous != nil || paths.capacity.pressureRounds < 2 ||
		!paths.active.healthy() || !paths.active.measuredRecently(now) {
		return false
	}
	for _, s := range paths.sessions {
		if s != paths.active && s.comparison.wins > 0 && s.healthy() && s.measuredRecently(now) {
			return false
		}
	}
	return true
}

func (paths *peerPaths) stopSplit(reason string) {
	if paths.split != nil {
		paths.split = nil
		paths.splitReason = reason
		paths.capacity.pressureRounds = 0
		paths.capacity.flows = nil
	}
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
	mode := primary.pathModeLocked()
	if primary.preference(mode) != secondary.preference(mode) {
		return false
	}
	switch {
	case primary.lease == nil && secondary.lease == nil:
		return primary.remoteEndpoint().Addr() != secondary.remoteEndpoint().Addr()
	case primary.lease != nil && secondary.lease != nil:
		return !shareRelay(primary.path, secondary.path)
	default:
		return true
	}
}

func (s *session) canStripeWith(other *session) bool {
	return s.kind == other.kind && (s.unloadedRTT()-other.unloadedRTT()).Abs() < reorderWait/2
}

func (n *Node) reviewSplitLocked(paths *peerPaths, measured *session, now time.Time) {
	primary, split := paths.active, paths.split
	if measured != primary && !paths.isSecondary(measured) {
		return
	}
	if !primary.healthy() || primary.closed.Load() || !n.sessionAllowedLocked(primary) {
		paths.stopSplit("unavailable")
		return
	}
	demand := &paths.capacity
	if split == nil {
		if primary.traffic.deliveryRate < minSplitRate || !paths.wantsCapacity(now) {
			return
		}
		var best *session
		for _, secondary := range paths.sessions {
			if secondary.comparison.standbyRounds < pathDecisionRounds || !secondary.measuredRecently(now) || !n.canSplitLocked(primary, secondary) {
				continue
			}
			if demand.singleTCP && !primary.canStripeWith(secondary) {
				continue
			}
			if demand.failedRate > 0 && !significantGain(demand.failedCost, secondary.smoothedCost()) {
				continue
			}
			if best == nil || secondary.smoothedCost() < best.smoothedCost() {
				best = secondary
			}
		}
		if best != nil {
			rate := primary.traffic.deliveryRate
			paths.split = &pathSplit{
				secondary: best, state: splitTrial, baseline: rate, checked: now,
				rate: [2]uint64{rate, rate},
			}
		}
		return
	}
	secondary := split.secondary
	if !n.canSplitLocked(primary, secondary) {
		paths.stopSplit("secondary unavailable")
		return
	}
	if !primary.traffic.sampledAt.After(split.checked) || !secondary.traffic.sampledAt.After(split.checked) {
		return
	}
	split.checked = now
	maps.DeleteFunc(demand.flows, func(_ flowKey, f *pathFlow) bool { return now.Sub(f.last) > pathIdleAfter })
	if split.state != splitDraining {
		rate := primary.traffic.deliveryRate + secondary.traffic.deliveryRate
		for i, s := range []*session{primary, secondary} {
			if r := s.traffic.deliveryRate; r != 0 && s.traffic.sendRate >= split.rate[i]/2 {
				split.rate[i] = (3*split.rate[i] + r) / 4
			}
		}
		offered := demand.offeredRate
		switch {
		case offered < minSplitRate || offered < split.baseline-split.baseline/10:
			// An application-limited window says nothing about network capacity.
			split.quiet++
			split.misses, split.gains = 0, 0
			if split.quiet < pathDecisionRounds {
				return
			}
			paths.splitReason = "low demand"
		case primary.traffic.deliveryRate == 0 || secondary.traffic.deliveryRate == 0 || rate < split.baseline+split.baseline/10:
			split.misses++
			split.quiet, split.gains = 0, 0
			if split.misses < pathDecisionRounds {
				return
			}
			demand.failedRate, demand.failedCost, demand.rateChanges = offered, secondary.smoothedCost(), 0
			paths.splitReason = "no throughput gain"
		default:
			split.misses, split.quiet = 0, 0
			if split.state == splitTrial {
				split.gains++
				if split.gains >= pathDecisionRounds {
					split.state = splitActive
				}
			}
			return
		}
		split.state = splitDraining
	}
	// A continuous flow may still be using the secondary. Stop assigning new
	// flows there and let the existing ones reach an idle gap.
	for _, f := range demand.flows {
		if f.lane == 1 && f.run == 0 && !f.idle(now, primary, secondary) {
			return
		}
	}
	paths.stopSplit(paths.splitReason)
}

func (f *pathFlow) idle(now time.Time, primary, secondary *session) bool {
	return f.last.IsZero() || now.Sub(f.last) > max(50*time.Millisecond, primary.rtt, secondary.rtt)
}

func (n *Node) assignPacketLocked(paths *peerPaths, q *ipQueue, pkt *outboundPacket, now time.Time) *session {
	primary, split, d := paths.active, paths.split, &paths.capacity
	size := len(pkt.payload())
	d.offeredBytes += uint64(size)
	if d.flows == nil && d.multiple && d.queued {
		return primary
	}
	key := packetFlow(pkt.innerPacket, pkt.payload())
	if key.ports == 0 {
		return primary
	}
	if split == nil {
		if d.firstFlow.ports == 0 {
			d.firstFlow = key
		} else if key != d.firstFlow {
			d.multiple = true
		}
		// Ignore less than 5 ms of queueing and bursts that drain within one RTT.
		if rate := primary.traffic.deliveryRate; rate < minSplitRate || uint64(q.queuedBytes(primary)) <= rate/200 {
			d.backlogSince = time.Time{}
		} else if d.backlogSince.IsZero() {
			d.backlogSince = now
		} else if now.Sub(d.backlogSince) >= primary.rtt {
			d.queued = true
		}
		if d.flows == nil {
			return primary
		}
	} else if !primary.healthy() || !split.secondary.healthy() || size > min(primary.remoteIPLimit, split.secondary.remoteIPLimit) {
		return primary
	}
	flow := d.flows[key]
	if flow == nil {
		if len(d.flows) >= maxPortQueue || split != nil && split.state == splitDraining {
			return primary
		}
		flow = &pathFlow{since: now}
		d.flows[key] = flow
	}
	if split == nil {
		flow.last = now
		return primary
	}
	secondary := split.secondary
	gap := flow.idle(now, primary, secondary)
	if split.state == splitDraining && (gap || flow.run != 0 || flow.lane == 0) {
		delete(d.flows, key)
		return primary
	}
	if key.protocol == 6 && !flow.last.IsZero() && now.Sub(flow.last) < pathIdleAfter {
		gap = false
	}
	if gap {
		*flow = pathFlow{since: now}
	}
	flow.last = now

	// An existing bulk TCP flow should finish its unsequenced prefix on the primary.
	choose := gap && (key.protocol != 6 || len(d.flows) > 1)
	if key.protocol == 6 {
		if now.Sub(flow.since) > time.Second {
			if flow.bytes < minStripeBytes {
				flow.run, flow.sequence = 0, 0
			}
			flow.bytes, flow.since = 0, now
		}
		flow.bytes += uint64(size)
		bulk := flow.bytes >= minStripeBytes || flow.run != 0
		if bulk && split.state != splitDraining && !split.flowOnly && primary.canStripeWith(secondary) {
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
		// The unsequenced prefix and the striped suffix run on separate
		// streams. Queued bytes cannot have drained since the last Pong.
		d := &paths.active.traffic
		pending := time.Duration(uint64(q.queuedBytes(paths.active)) * uint64(time.Second) / split.baseline)
		if paths.active.lease != nil && d.sentBytes >= d.remote.BytesReceived && d.remote.Dropped == 0 {
			flight := time.Duration(float64(d.sentBytes-d.remote.BytesReceived) / float64(split.baseline) * float64(time.Second))
			pending += max(0, flight-now.Sub(d.sampledAt))
		}
		ready := now.Add(min(maxPacingDelay, pending+paths.active.rtt+pacingSlack))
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
		pkt.releaseAt = finish.Add(-pacingSlack)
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
	size := len(pkt.payload())
	s.traffic.sentBytes += uint64(size)
	// A single IP packet this large can exceed the initial QUIC packet budget.
	s.traffic.sentLarge = s.traffic.sentLarge || size >= initialQUICPacketSize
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
