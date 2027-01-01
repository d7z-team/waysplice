package waysplice

import (
	"context"
	"errors"
	"io"
	"net"
	"time"

	"gopkg.d7z.net/waysplice/internal/protocol"
)

const streamFailureThreshold = 2

type streamCheckTrigger uint8

const (
	noStreamCheck streamCheckTrigger = iota
	verifyStream
	failedTransfer
)

// Ping liveness and the ability to carry a full QUIC stream packet can diverge.
// The probe batch serializes checks on a session. Node.mu protects this state.
type streamCheck struct {
	pending                             streamCheckTrigger
	repairing                           bool
	failures                            int
	avoidUntil, retryAfter, recoveredAt time.Time
}

func (s *session) supportsStreamProbeLocked() bool {
	probe := s.traffic.remote.StreamProbe
	return probe == protocol.Pong_SUPPORTED || probe == protocol.Pong_REQUESTED
}

// EOF also ends an empty lookup or a refused circuit.
func controlTransportError(ctx context.Context, err error) bool {
	if err == nil || ctx.Err() == context.Canceled || errors.Is(err, context.Canceled) ||
		errors.Is(err, io.EOF) || errors.Is(err, ErrPathPolicy) {
		return false
	}
	if e, ok := errors.AsType[net.Error](err); ok && e.Timeout() {
		return true
	}
	if op, ok := errors.AsType[*net.OpError](err); ok {
		return op.Op == "read" || op.Op == "write"
	}
	return errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) || errors.Is(err, io.ErrClosedPipe)
}

// A verified lookup reply restores a path without echo support. On newer
// QUIC sessions a small response cannot rule out a stalled full-size packet.
func (s *session) recordControlResult(ctx context.Context, err error) (retry bool) {
	if err != nil && !controlTransportError(ctx, err) {
		return false
	}
	n := s.n
	n.mu.Lock()
	defer n.mu.Unlock()
	if err == nil {
		c := &s.streamCheck
		if !s.supportsStreamProbeLocked() && !c.repairing {
			c.failures, c.avoidUntil = 0, time.Time{}
			c.pending = min(c.pending, verifyStream)
		}
		return false
	}
	if err := n.checkSessionLocked(s); err != nil {
		return err == net.ErrClosed
	}
	s.requestStreamCheckLocked(failedTransfer)
	s.streamCheck.avoidUntil = time.Now().Add(pathHoldDown)
	return true
}

func (s *session) updateStreamCheckLocked(now time.Time, success bool, probe protocol.Pong_StreamProbe, lost uint64) {
	c := &s.streamCheck
	if !success {
		// A missed Ping breaks the streak. Keep an uplink recheck pending
		// until the next successful Ping can establish echo support.
		c.failures = 0
		c.pending = min(c.pending, verifyStream)
		if s.lease != nil {
			s.requestStreamCheckLocked(verifyStream)
		}
		return
	}
	if s.q == nil {
		return
	}
	retry := c.failures >= streamFailureThreshold && !now.Before(c.retryAfter)
	// A hint received during cooldown is still actionable on the first Ping after it.
	hint := s.outgoing && probe == protocol.Pong_REQUESTED &&
		(s.traffic.remote.StreamProbe != protocol.Pong_REQUESTED || s.lastProbeSuccess.Before(c.retryAfter))
	relayLoss := lost > s.lost+1 && now.Sub(s.lastCircuitTraffic) < pathIdleAfter
	if retry || hint || relayLoss {
		c.queue(verifyStream, now)
	}
}

func (s *session) requestStreamCheckLocked(trigger streamCheckTrigger) {
	if s.lease != nil {
		// End-to-end failure alone cannot identify the failed relay leg.
		s, trigger = s.lease.legs[0], verifyStream
	}
	if s.q != nil && s.streamCheck.queue(trigger, time.Now()) && !s.probing {
		s.n.requestProbeLocked(s, true)
	}
}

// Keep real transfer failures even if an uplink change queued a check first.
func (c *streamCheck) queue(trigger streamCheckTrigger, now time.Time) bool {
	if c.repairing || now.Before(c.retryAfter) {
		return false
	}
	if c.pending != noStreamCheck {
		c.pending = max(c.pending, trigger)
		return false
	}
	if !now.Before(c.avoidUntil) {
		c.failures = 0
	}
	c.pending = trigger
	return true
}

// Only a verified echo clears suspicion. Without echo support each failure
// needs independent evidence from a transfer followed by a successful Ping.
func (s *session) recordStreamCheckLocked(err error, now time.Time) bool {
	c := &s.streamCheck
	trigger := c.pending
	c.pending = noStreamCheck
	probed := s.supportsStreamProbeLocked()
	if probed {
		if err == nil {
			c.failures = 0
			c.avoidUntil = time.Time{}
			return false
		}
		if !controlTransportError(s.ctx, err) {
			return false
		}
	} else if trigger != failedTransfer {
		return false
	}
	c.avoidUntil = now.Add(pathHoldDown)
	c.failures++
	if c.failures < streamFailureThreshold {
		if probed {
			c.pending = verifyStream
		}
		return false
	}
	c.retryAfter = now.Add(directRetryDelay)
	return true
}

// The probe slot stays occupied while we drop Node.mu for network I/O.
func (n *Node) checkStreamLocked(s *session, timeout time.Duration) {
	// An uplink change schedules a new Hello even if the peer address
	// stays the same. Leave the check pending for that round.
	if s.lastHello.IsZero() {
		return
	}
	c := &s.streamCheck
	endpoint := s.remoteEndpoint()
	probe := s.supportsStreamProbeLocked()
	var err error
	if probe {
		n.mu.Unlock()
		ctx, cancel := context.WithTimeout(s.ctx, timeout)
		_, err = s.echo(ctx, streamProbeSize)
		cancel()
		n.mu.Lock()
		if !n.usableLocked(s) || s.lastHello.IsZero() || endpoint != s.remoteEndpoint() || c.pending == noStreamCheck {
			return
		}
	}
	now := time.Now()
	if !s.recordStreamCheckLocked(err, now) {
		return
	}

	if s.outgoing {
		c.repairing = n.tryTaskLocked(n.alternateProbeSlots, func() {
			fresh, _ := n.dialEndpoint(n.ctx, s.peer, Endpoint{"udp", endpoint}, false)
			n.mu.Lock()
			// The peer may have closed the old session before local admission.
			if fresh != nil && fresh != s && fresh.outgoing {
				fresh.streamCheck.recoveredAt = fresh.registeredAt
				fresh.streamCheck.retryAfter = fresh.registeredAt.Add(directRetryDelay)
			}
			c.repairing = false
			n.mu.Unlock()
		})
		if !c.repairing {
			c.retryAfter = time.Time{}
		}
	}
	s.degradeIPLocked(n.peers[s.peer], now, "stream timeout")
	port := n.port
	// New dialers verify the Pong hint independently. A legacy dialer
	// only detects a lost inbound path when the connection is closed.
	closeLegacy := !s.outgoing && !probe
	n.mu.Unlock()
	if port != nil {
		port.handoffQueue(s.peer)
	}
	if closeLegacy {
		s.close()
	}
	n.mu.Lock()
}
