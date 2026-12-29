package waysplice

import (
	"encoding/binary"
	"maps"
	"time"

	"gopkg.d7z.net/waysplice/internal/protocol"
)

const (
	reorderWait     = 20 * time.Millisecond
	maxReorderBytes = maxPortQueue * maxReusableIPSize
)

type stripeKey struct {
	binding [32]byte
	run     uint64
}

type arrival struct {
	path   *session
	packet []byte
	at     time.Time
}

type reorderFlow struct {
	next       uint32
	last       time.Time
	pending    map[uint32]arrival
	timer      *time.Timer
	delivering bool
}

// A stripe is ordered only within its authenticated flow run. Check the
// current policy and attachment at delivery, including after a gap timeout.
func (n *Node) receiveStripe(s *session, b []byte) []byte {
	n.mu.Lock()
	p := n.port
	if p == nil || len(b) <= protocol.StripeHeaderSize || len(b) > n.o.MaxIPSize+protocol.StripeHeaderSize || !n.usableLocked(s) {
		s.traffic.received.Dropped++
		n.mu.Unlock()
		return b
	}
	n.mu.Unlock()
	k := stripeKey{s.firewallPeer.Binding, binary.BigEndian.Uint64(b)}
	seq := binary.BigEndian.Uint32(b[8:])
	now := time.Now()
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return b
	}
	f := p.reorder[k]
	if f == nil {
		if p.reorder == nil {
			p.reorder = make(map[stripeKey]*reorderFlow)
		}
		if !now.Before(p.reorderSweep) {
			maps.DeleteFunc(p.reorder, func(_ stripeKey, f *reorderFlow) bool {
				return !f.delivering && len(f.pending) == 0 && now.Sub(f.last) > pathIdleAfter
			})
			p.reorderSweep = now.Add(time.Second)
		}
		if len(p.reorder) < maxPortQueue {
			f = &reorderFlow{}
			p.reorder[k] = f
		}
	}
	// A full window must still admit its missing head. Late packets remain
	// useful to TCP, but must not advance the ordering cursor a second time.
	head := f != nil && !f.delivering && seq == f.next
	if head {
		f.last = now
		f.delivering = true
		f.next++
	} else if f == nil || seq >= f.next {
		if f != nil && f.pending[seq].packet != nil {
			p.mu.Unlock()
			return b
		}
		// Charge at least one pool buffer even for a tiny packet.
		size := max(cap(b), maxReusableIPSize)
		if f != nil && len(f.pending) < maxPeerQueue && p.reorderBytes+size <= maxReorderBytes {
			if f.pending == nil {
				f.pending = make(map[uint32]arrival)
			}
			f.last = now
			f.pending[seq] = arrival{s, b, now}
			p.reorderBytes += size
			if !f.delivering && f.timer == nil {
				p.armGapLocked(f, reorderWait)
			}
			p.mu.Unlock()
			return nil
		}
		n.mu.Lock()
		s.traffic.received.ReorderTimeouts++
		n.mu.Unlock()
	}
	p.mu.Unlock()
	reusable := n.receiveIP(s, b[protocol.StripeHeaderSize:], p)
	if head {
		p.drainArrivals(f)
	}
	if reusable == nil {
		return nil
	}
	return b
}

func (p *IPPort) armGapLocked(f *reorderFlow, delay time.Duration) {
	f.timer = time.AfterFunc(delay, func() {
		p.mu.Lock()
		f.timer = nil
		if p.closed || f.delivering || len(f.pending) == 0 {
			p.mu.Unlock()
			return
		}
		f.delivering = true
		p.node.wg.Add(1)
		p.mu.Unlock()
		defer p.node.wg.Done()
		p.drainArrivals(f)
	})
}

func (p *IPPort) drainArrivals(f *reorderFlow) {
	p.mu.Lock()
	defer p.mu.Unlock()
	defer func() { f.delivering = false }()
	for !p.closed && len(f.pending) > 0 {
		v, ok := f.pending[f.next]
		if !ok {
			if f.timer != nil {
				return
			}
			var first uint32
			var oldest time.Time
			for seq, a := range f.pending {
				if oldest.IsZero() || seq < first {
					first = seq
				}
				if oldest.IsZero() || a.at.Before(oldest) {
					oldest = a.at
				}
			}
			if left := reorderWait - time.Since(oldest); left > 0 {
				p.armGapLocked(f, left)
				return
			}
			f.next = first
			v = f.pending[first]
			p.node.mu.Lock()
			v.path.traffic.received.ReorderTimeouts++
			p.node.mu.Unlock()
		}
		delete(f.pending, f.next)
		f.next++
		p.reorderBytes -= max(cap(v.packet), maxReusableIPSize)
		p.mu.Unlock()
		p.node.receiveIP(v.path, v.packet[protocol.StripeHeaderSize:], p)
		p.mu.Lock()
	}
}
