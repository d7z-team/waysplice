package waysplice

import (
	"context"
	"io"
	"maps"
	"net"
	"net/netip"
	"slices"
	"time"

	"gopkg.d7z.net/waysplice/internal/protocol"
	"gopkg.d7z.net/waysplice/pki"
)

const (
	circuitReady byte = 0x01

	maxCircuitNodes = 16
)

func appendPath(b []byte, path []PeerID) []byte {
	b = slices.Grow(b, len(path)*len(PeerID{}))
	for i := range path {
		b = append(b, path[i][:]...)
	}
	return b
}

func parsePath(b []byte) []PeerID {
	const width = len(PeerID{})
	if len(b) == 0 || len(b)%width != 0 || len(b) > maxCircuitNodes*width {
		return nil
	}
	// A forwarded lookup appends the local hop before contacting neighbors.
	count := len(b) / width
	path := make([]PeerID, count, count+1)
	for i := range path {
		id := PeerID(b[i*width:])
		if id == (PeerID{}) || slices.Contains(path[:i], id) {
			return nil
		}
		path[i] = id
	}
	return path
}

// DefaultMaxCircuits is the node-wide limit for concurrent relay circuits.
const DefaultMaxCircuits = 512

// InboundCircuitLimits applies to both terminating and forwarding circuits.
type InboundCircuitLimits struct {
	// Default is the per-neighbor ceiling. Zero uses the node's total capacity.
	Default int
	// ByPeer overrides Default by authenticated neighbor, including across sessions.
	ByPeer map[PeerID]int
}

// RelayStatus is a snapshot of local circuit admission and maintenance.
type RelayStatus struct {
	// Enabled is the current topology's permission to forward transit circuits.
	Enabled  bool
	Draining bool
	// TransitCircuits includes forwarding circuits under construction.
	TransitCircuits int
	// InboundCircuits counts live inbound reservations by the requesting neighbor.
	InboundCircuits map[PeerID]int
	// Rejections are cumulative over this Node's lifetime.
	RejectedCapacity, RejectedPeerLimit, RejectedDraining uint64
}

// RelayStatus reports current reservations and cumulative admission rejections.
func (n *Node) RelayStatus() RelayStatus {
	n.mu.Lock()
	defer n.mu.Unlock()
	status := n.relay
	status.Enabled = n.policy.Load().members[n.id].Transit
	status.InboundCircuits = maps.Clone(status.InboundCircuits)
	return status
}

// SetTransitDraining pauses new transit circuits and topology query forwarding.
// Existing circuits continue until closed or their authorization is withdrawn.
func (n *Node) SetTransitDraining(draining bool) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.state == closed || n.ctx.Err() != nil {
		return ErrNodeClosed
	}
	n.relay.Draining = draining
	return nil
}

type circuitLease struct {
	n       *Node
	ctx     context.Context
	cancel  context.CancelFunc
	path    []PeerID
	legs    []*session // adjacent direct sessions, protected by n.mu
	ends    []net.Conn // streams owned by this reservation, protected by n.mu
	inbound PeerID
	transit bool
	trial   bool
	trialOf *session // Retained only until the authenticated session registers.
	ready   bool     // Both transit legs are established, protected by n.mu.

	// Only the receiving endpoint monitors sustained end-to-end degradation.
	lastReview time.Time
	baseline   time.Duration
	slowRounds int
}

func (l *circuitLease) recordForwardLocked(now time.Time) {
	for _, leg := range l.legs {
		leg.lastCircuitTraffic = now
	}
}

func (n *Node) inboundAtLimitLocked(peer PeerID) bool {
	limit, ok := n.o.InboundCircuitLimits.ByPeer[peer]
	if !ok {
		limit = n.o.InboundCircuitLimits.Default
	}
	return limit > 0 && n.relay.InboundCircuits[peer] >= limit
}

func (l *circuitLease) reserve() bool {
	n := l.n
	n.mu.Lock()
	defer n.mu.Unlock()
	l.ctx = n.ctx
	if !l.allowedLocked() {
		return false
	}
	if l.trial && !l.reserveTrialLocked() {
		return false
	}
	if l.transit && n.relay.Draining {
		n.relay.RejectedDraining++
		return false
	}
	if len(n.circuits) >= n.o.MaxCircuits {
		n.relay.RejectedCapacity++
		return false
	}
	if l.inbound != (PeerID{}) {
		if n.inboundAtLimitLocked(l.inbound) {
			n.relay.RejectedPeerLimit++
			return false
		}
		n.relay.InboundCircuits[l.inbound]++
	}
	if l.transit {
		n.relay.TransitCircuits++
	}
	l.ctx, l.cancel = context.WithCancel(n.ctx)
	n.circuits[l] = struct{}{}
	return true
}

func (l *circuitLease) close() {
	n := l.n
	n.mu.Lock()
	if l.cancel == nil {
		n.mu.Unlock()
		return
	}
	l.cancel()
	l.cancel = nil
	ends := l.ends
	n.mu.Unlock()
	for _, c := range ends {
		// A yamux stream may keep reading after a local FIN.
		_ = c.SetDeadline(time.Now())
		c.Close()
	}

	n.mu.Lock()
	defer n.mu.Unlock()
	delete(n.circuits, l)
	if l.transit {
		n.relay.TransitCircuits--
	}
	if l.inbound != (PeerID{}) {
		counts := n.relay.InboundCircuits
		counts[l.inbound]--
		if counts[l.inbound] == 0 {
			delete(counts, l.inbound)
		}
	}
}

func (l *circuitLease) allowedLocked() bool {
	if l.ctx.Err() != nil || !l.n.circuitAllowedLocked(l.path) {
		return false
	}
	for _, s := range l.legs {
		if s.closed.Load() || !l.n.sessionAllowedLocked(s) {
			return false
		}
	}
	return true
}

func (n *Node) circuitAllowedLocked(path []PeerID) bool {
	return n.relayPathAllowedLocked(path, pki.Addresses{})
}

// A signed query can identify its origin before discovery has learned its addresses.
func (n *Node) relayPathAllowedLocked(path []PeerID, remote pki.Addresses) bool {
	p := n.policy.Load()
	if !n.memberOf(p) || len(path) < 3 || len(path) > maxCircuitNodes {
		return false
	}
	pos := slices.Index(path, n.id)
	if pos < 0 {
		return false
	}
	last := len(path) - 1
	if pos == 0 || pos == last {
		if _, mode := n.peerPathModesLocked(path[last-pos], remote); !mode.allowsRelay() {
			return false
		}
	} else if !p.members[n.id].Transit {
		return false
	}
	for i, peer := range path {
		if peer == (PeerID{}) || slices.Contains(path[:i], peer) {
			return false
		}
		neighbor := i == pos-1 || i == pos+1
		if p.automatic {
			if n.peerPathOverrides[peer] == Blocked || neighbor && n.preferredSessionLocked(n.peers[peer], true, nil) == nil {
				return false
			}
			continue
		}
		m, ok := p.members[peer]
		if !ok || i > 0 && !slices.Contains(m.Links, path[i-1]) || i > 0 && i < last && !m.Transit {
			return false
		}
		if neighbor && !n.peerPathModeLocked(peer).allowsDirect() {
			return false
		}
	}
	return true
}

func (l *circuitLease) openNextLeg(ctx context.Context, next PeerID, request *protocol.Circuit, s *session) (net.Conn, error) {
	n := l.n
	if s != nil && (s.n != n || s.peer != next || s.lease != nil) {
		return nil, ErrPathPolicy
	}
	n.mu.Lock()
	if s == nil {
		s = n.controlSessionLocked(next, true)
		if s == nil && !n.policy.Load().automatic {
			n.mu.Unlock()
			var err error
			s, err = n.dialDirect(ctx, next)
			if err != nil {
				return nil, err
			}
			n.mu.Lock()
		}
	} else if !n.usableLocked(s) {
		s = s.controlBackupLocked(time.Now())
	}
	if s == nil {
		n.mu.Unlock()
		return nil, ErrPeerUnavailable
	}
	l.legs = append(l.legs, s)
	allowed := n.usableLocked(s) && l.allowedLocked()
	n.mu.Unlock()
	if !allowed {
		return nil, ErrPathPolicy
	}
	c, err := s.open(ctx)
	if err != nil {
		return nil, err
	}
	deadline, _ := ctx.Deadline() // Both callers budget for the remaining hops.
	if err := c.SetDeadline(deadline); err != nil {
		c.Close()
		return nil, err
	}
	// Own the stream before requesting the route so withdrawal interrupts the ready wait.
	n.mu.Lock()
	if !l.allowedLocked() {
		n.mu.Unlock()
		c.Close()
		return nil, ErrPathPolicy
	}
	l.ends = append(l.ends, c)
	n.mu.Unlock()
	if err = protocol.WriteFrame(c, protocol.Op_CIRCUIT, request); err != nil {
		return nil, err
	}
	var ack [1]byte
	if _, err = io.ReadFull(c, ack[:]); err != nil {
		return nil, err
	}
	if ack[0] != circuitReady {
		return nil, ErrPathPolicy
	}
	return c, nil
}

func (n *Node) startCircuit(parent context.Context, path []PeerID, trial bool, first *session) error {
	if err := parent.Err(); err != nil {
		return err
	}
	if len(path) < 3 || path[0] != n.id {
		return ErrPathPolicy
	}
	deadline := time.Now().Add(n.o.DialTimeout * time.Duration(len(path)))
	if end, ok := parent.Deadline(); ok && end.Before(deadline) {
		deadline = end
	}
	for attempt := 0; ; attempt++ {
		l := &circuitLease{n: n, path: path, trial: trial}
		if !l.reserve() {
			return ErrPathPolicy
		}
		err := l.establish(parent, deadline, first)
		if err == nil || len(l.legs) == 0 || parent.Err() != nil || !controlTransportError(parent, err) {
			return err
		}
		// A stalled downstream handshake is only a reason to check this leg.
		leg := l.legs[0]
		n.mu.Lock()
		leg.requestStreamCheckLocked(verifyStream)
		first = nil
		if now := time.Now(); !trial && attempt == 0 && now.Before(deadline) {
			first = leg.controlBackupLocked(now)
		}
		n.mu.Unlock()
		if first == nil {
			return err
		}
	}
}

// A policy withdrawal cancels the lease independently of the caller. Only
// the setup phase uses the caller's deadline, shared across both attempts.
func (l *circuitLease) establish(parent context.Context, deadline time.Time, first *session) error {
	ctx, cancel := context.WithDeadline(l.ctx, deadline)
	defer cancel()
	unlink := context.AfterFunc(parent, cancel)
	defer unlink()
	stop := context.AfterFunc(ctx, l.close)
	c, err := l.openNextLeg(ctx, l.path[1], &protocol.Circuit{Path: appendPath(nil, l.path), Trial: l.trial}, first)
	if !stop() && err == nil {
		err = ctx.Err()
	}
	if err != nil {
		l.close()
		return err
	}
	return l.attachEndpoint(ctx, c, true)
}

func (l *circuitLease) attachEndpoint(ctx context.Context, c net.Conn, out bool) error {
	path := l.path
	if !out {
		path = slices.Clone(path)
		slices.Reverse(path)
	}
	s, err := l.n.attachTLS(ctx, c, path[len(path)-1], path, out, l, netip.AddrPort{})
	if err != nil || s.lease != l {
		l.close()
	}
	return err
}

func (n *Node) forwardCircuit(s *session, c net.Conn, b []byte) bool {
	var request protocol.Circuit
	if request.UnmarshalVT(b) != nil {
		return false
	}
	path := parsePath(request.Path)
	if len(path) < 3 {
		return false
	}
	pos := slices.Index(path, n.id)
	if pos <= 0 || s.peer != path[pos-1] {
		return false
	}
	l := &circuitLease{
		n: n, path: path, inbound: s.peer, transit: pos < len(path)-1,
		trial: request.Trial && pos == len(path)-1, ends: []net.Conn{c}, legs: []*session{s},
	}
	if !l.reserve() {
		return false
	}
	var next net.Conn
	if l.transit {
		// The upstream ready reply waits for all remaining cold legs.
		ctx, cancel := context.WithTimeout(l.ctx, n.o.DialTimeout*time.Duration(len(path)-pos))
		deadline, _ := ctx.Deadline()
		err := c.SetDeadline(deadline)
		if err == nil {
			next, err = l.openNextLeg(ctx, path[pos+1], &request, nil)
			if len(l.legs) == 2 && controlTransportError(ctx, err) {
				n.mu.Lock()
				l.legs[1].requestStreamCheckLocked(verifyStream)
				n.mu.Unlock()
			}
		}
		cancel()
		if err != nil {
			l.close()
			return true
		}
		n.mu.Lock()
		l.ready = true
		n.mu.Unlock()
	}
	if err := protocol.WriteExact(c, []byte{circuitReady}); err != nil {
		l.close()
		return true
	}
	if !l.transit {
		if err := l.attachEndpoint(l.ctx, c, false); controlTransportError(s.ctx, err) {
			n.mu.Lock()
			s.requestStreamCheckLocked(verifyStream)
			n.mu.Unlock()
		}
		return true
	}
	if c.SetDeadline(time.Time{}) != nil || next.SetDeadline(time.Time{}) != nil {
		l.close()
		return true
	}
	// The lease owns both streams. Release the incoming request slot once ready.
	n.wg.Go(func() { l.forward(next, c, relayDirection{s.peer, path[pos+1]}) })
	n.wg.Go(func() { l.forward(c, next, relayDirection{path[pos+1], s.peer}) })
	return true
}

func (l *circuitLease) forward(dst, src net.Conn, direction relayDirection) {
	defer l.close()
	n := l.n
	window := n.shaper.openWindow(direction)
	defer n.shaper.closeWindow(direction)
	buf := make([]byte, relayBlockSize)
	for l.ctx.Err() == nil {
		count, err := src.Read(buf)
		for data := buf[:count]; len(data) > 0; {
			select {
			case window.slots <- struct{}{}:
			case <-l.ctx.Done():
				return
			}
			size, err := n.shaper.schedule(l.ctx, direction.from, len(data))
			if err != nil {
				<-window.slots
				return
			}
			n.mu.Lock()
			permit := l.allowedLocked()
			if permit {
				l.recordForwardLocked(time.Now())
			}
			n.mu.Unlock()
			if permit {
				err = protocol.WriteExact(dst, data[:size])
			}
			n.shaper.finishWrite(direction.from)
			<-window.slots
			if !permit || err != nil {
				return
			}
			data = data[size:]
		}
		if err != nil {
			return
		}
	}
}
