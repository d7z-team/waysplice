package waysplice

import (
	"encoding/binary"
	"maps"
	"net/netip"
	"time"

	ippacket "gopkg.d7z.net/waysplice/internal/packet"
)

type flowKey struct {
	innerPacket
	ports    uint32
	protocol byte
}

func packetFlow(ip innerPacket, b []byte) flowKey {
	payload := ippacket.Transport(b)
	key := flowKey{innerPacket: ip, protocol: payload.Proto}
	if payload.Fragment {
		key.protocol = payload.FragmentProto
	} else if (key.protocol == 6 || key.protocol == 17) && len(payload.Data) >= 4 {
		key.ports = binary.BigEndian.Uint32(payload.Data)
	}
	return key
}

const maxFlowBindings = 8192

type flowBinding struct {
	key     flowKey
	peer    PeerID
	until   time.Time
	pending int
}

func (f *flowBinding) active(now time.Time) bool {
	return f != nil && (f.pending != 0 || now.Before(f.until))
}

func (f *flowBinding) refresh(now time.Time) {
	idle := 5 * time.Minute
	if f.key.protocol == 6 {
		idle = ippacket.TCPIdleTimeout
	}
	f.until = now.Add(idle)
}

// Reclaim expired entries before deciding whether a new flow can use
// changing quality samples. Never displace an admitted flow to make room.
func (p *IPPort) canBindFlowLocked(key flowKey, now time.Time) bool {
	if !now.Before(p.flowSweep) {
		maps.DeleteFunc(p.lookupUntil, func(_ netip.Addr, until time.Time) bool { return !now.Before(until) })
		maps.DeleteFunc(p.flows, func(_ flowKey, v *flowBinding) bool { return !v.active(now) })
		p.flowSweep = now.Add(time.Minute)
	}
	return len(p.flows) < maxFlowBindings || p.flows[key] != nil
}

func (p *IPPort) bindFlowLocked(key flowKey, peer PeerID) *flowBinding {
	if p.flows == nil {
		p.flows = make(map[flowKey]*flowBinding)
	}
	pin := &flowBinding{key: key, peer: peer}
	p.flows[key] = pin
	return pin
}

// An in-flight packet can outlive a withdrawal and a new binding for the
// same flow. Its completion may only commit or release its own selection.
func (p *IPPort) finishFlowLocked(packet *outboundPacket, sent bool) {
	pin := packet.binding
	if pin == nil {
		return
	}
	packet.binding = nil
	pin.pending--
	if sent {
		pin.refresh(time.Now())
	} else if pin.pending == 0 && pin.until.IsZero() && p.flows[pin.key] == pin {
		delete(p.flows, pin.key)
	}
}

// Called with both port and node locks. Only unbound flows need to wait
// for an address lookup shared with other flows to the same destination.
func (p *IPPort) enqueueGatewayLocked(cfg *topologyView, packet *outboundPacket, lookupComplete bool) (PeerID, error) {
	n := p.node
	dst := packet.destination
	rule := cfg.importRoute(dst)
	vip := cfg.cluster.ValidAnycast(dst)
	if !cfg.automatic || !vip && !rule.Prefix.IsValid() {
		return PeerID{}, ErrNextHopRequired
	}
	if rule.Via.IsValid() {
		peer := n.pinnedGatewayLocked(rule.Via, dst)
		if peer == (PeerID{}) {
			return PeerID{}, ErrPeerUnavailable
		}
		return peer, p.enqueuePeerLocked(cfg, peer, packet)
	}
	key := packetFlow(packet.innerPacket, packet.payload())
	now := time.Now()
	var peer PeerID
	pin := p.flows[key]
	if pin.active(now) {
		intro := n.introductions.byPeer[pin.peer]
		if prefix, _ := n.gatewayPathLocked(pin.peer, &intro, key.innerPacket, now); prefix.IsValid() {
			peer = pin.peer
		} else {
			delete(p.flows, key)
			pin = nil
		}
	}
	bind := true
	if peer == (PeerID{}) {
		refresh := !lookupComplete && !now.Before(p.lookupUntil[dst])
		if p.pending[dst] != nil || refresh && vip {
			return PeerID{}, ErrPeerUnavailable
		}
		// Flows that cannot be pinned need a stable hash across probe rounds.
		bind = p.canBindFlowLocked(key, now)
		var bits int
		peer, bits = n.selectGatewayLocked(key, now, bind)
		if peer == (PeerID{}) || refresh && (bits == 0 || bits < rule.Prefix.Bits()) {
			return PeerID{}, ErrPeerUnavailable
		}
	}
	if err := p.enqueuePeerLocked(cfg, peer, packet); err != nil || !bind {
		return peer, err
	}
	// Replacing a peer instance during enqueue can discard the old queue.
	if !pin.active(now) {
		pin = p.bindFlowLocked(key, peer)
	}
	pin.pending++
	packet.binding = pin
	return peer, nil
}
