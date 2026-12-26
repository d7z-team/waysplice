package waysplice

import (
	"crypto/rand"
	"errors"
	"slices"
	"time"
)

const maxPathProbes = 4

// The node lock protects both the batch and each session's probe schedule.
type probeBatch struct {
	pending []*session
	active  int
	rescan  bool
}

// Even a slow health probe must leave time to renew signed introductions.
func (p ProbeOptions) scanInterval() time.Duration {
	return min(p.Interval, introductionRefreshLead/2)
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
	n.probes.pending = append(n.probes.pending, s)
	n.dispatchProbesLocked()
}

func (n *Node) dispatchProbesLocked() {
	batch := &n.probes
	if n.state != running || batch.active == maxPathProbes {
		return
	}
	now := time.Now()
	// Allow a late start in the preceding round without skipping a whole tick.
	probeAfter := n.o.Probe.Interval - n.o.Probe.scanInterval()/4
	if batch.rescan {
		clear(batch.pending)
		batch.pending = batch.pending[:0]
		for _, paths := range n.peers {
			for _, s := range paths.sessions {
				if !s.probing && (s.confirmProbe || now.Sub(s.lastProbe) >= probeAfter || !now.Before(s.nextHello)) {
					batch.pending = append(batch.pending, s)
				}
			}
		}
		// Pop from the end so subsequent scans can reuse the whole buffer.
		slices.SortFunc(batch.pending, func(a, b *session) int {
			if a.confirmProbe != b.confirmProbe {
				if a.confirmProbe {
					return 1
				}
				return -1
			}
			return b.lastProbe.Compare(a.lastProbe)
		})
		batch.rescan = false
	}
	for batch.active < maxPathProbes && len(batch.pending) > 0 {
		last := len(batch.pending) - 1
		s := batch.pending[last]
		batch.pending[last] = nil
		batch.pending = batch.pending[:last]
		if !n.usableLocked(s) {
			continue
		}
		ping := now.Sub(s.lastProbe) >= probeAfter
		if s.confirmProbe {
			c := n.conflicts[s.peer]
			ping = ping || c.keep == s.instance && c.confirmedAt.IsZero() && now.Before(c.confirmBy)
			s.confirmProbe = false
		}
		if !ping && now.Before(s.nextHello) {
			continue
		}
		if ping {
			s.lastProbe = now
		}
		batch.active++
		s.probing = true
		n.wg.Go(func() {
			if ping {
				n.probeSession(s)
			} else {
				n.exchangeAdvert(s)
			}
			n.mu.Lock()
			batch.active--
			s.probing = false
			// A collision during an exchange needs a fresh ping after it.
			batch.rescan = batch.rescan || s.confirmProbe
			n.dispatchProbesLocked()
			n.mu.Unlock()
		})
	}
}

func (n *Node) probeSession(s *session) {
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
		return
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
		return
	}
	if failures == 0 {
		n.exchangeAdvert(s)
	}

	n.mu.Lock()
	defer n.mu.Unlock()
	now = time.Now()
	elapsed := now.Sub(paths.lastAlternateProbe)
	// Compare by division so very long configured intervals cannot overflow.
	due := elapsed >= 5*time.Second && elapsed/5 >= n.o.Probe.Interval
	if failures == 1 {
		due = elapsed >= n.o.Probe.Interval
	}
	if !due || !n.usableLocked(s) {
		return
	}
	if n.tryTaskLocked(n.alternateProbeSlots, func() { n.probeAlternatePaths(s.peer) }) {
		paths.lastAlternateProbe = now
	}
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

	// A healthy inbound TCP connection already reaches this address. A
	// reverse dial to the sole listener in its family adds no alternate IP.
	tcpCandidates := 0
	if direct != nil && !failed && direct.kind == "tcp" && !direct.outgoing {
		for _, ep := range eps {
			if ep.Network == "tcp" && ep.Address.Addr().BitLen() == direct.endpoint.Addr().BitLen() {
				tcpCandidates++
			}
		}
	}
	var hadCandidate bool
	for i := range eps {
		index := (start + i) % len(eps)
		ep := eps[index]
		if tcpCandidates == 1 && ep.Network == "tcp" && ep.Address.Addr() == direct.endpoint.Addr() {
			continue
		}
		if ep.Network == "udp" && n.transports[ep.Address.Addr().Is6()] == nil {
			continue
		}
		n.mu.Lock()
		matched, outgoing := n.directEndpointLocked(peer, ep, false)
		if matched != nil || !failed && outgoing >= maxDirectPerFamily {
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
