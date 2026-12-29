package firewall

import (
	"encoding/binary"
	"maps"
	"net/netip"
	"time"

	"gopkg.d7z.net/waysplice/internal/packet"
)

const maxFlows = 16384

type flow struct {
	binding                                [32]byte
	local, remote                          netip.Addr
	localPort, remotePort                  uint16
	protocol                               byte
	echoInbound, forward, groupDestination bool
}

type state struct {
	until    time.Time
	revision *byte
	inbound  bool
	closing  bool
}

// Tracker belongs to one IP attachment. Its owner serializes all access.
type Tracker struct {
	flows     map[flow]state
	nextSweep time.Time
}

// Expire removes idle entries at most once per second.
func (t *Tracker) Expire(now time.Time) {
	if len(t.flows) == 0 || now.Before(t.nextSweep) {
		return
	}
	maps.DeleteFunc(t.flows, func(_ flow, s state) bool { return !now.Before(s.until) })
	t.nextSweep = now.Add(time.Second)
}

// Status summarizes a running firewall.
type Status struct {
	InboundRules    int    `json:"inbound_rules"`
	OutboundRules   int    `json:"outbound_rules"`
	DefaultOutbound bool   `json:"default_outbound"` // True when Config.Outbound is nil.
	ForwardRules    int    `json:"forward_rules"`
	ActiveFlows     int    `json:"active_flows"`
	DroppedInbound  uint64 `json:"dropped_inbound"`
	DroppedOutbound uint64 `json:"dropped_outbound"`
	DroppedForward  uint64 `json:"dropped_forward"`
}

// Status reports installed rules and stored flows.
func (p *Policy) Status(t *Tracker) Status {
	s := Status{DefaultOutbound: p.defaultOutbound}
	for i := range p.inbound {
		s.InboundRules += len(p.inbound[i])
		s.OutboundRules += len(p.outbound[i])
		s.ForwardRules += len(p.forwardIn[i]) + len(p.forwardOut[i])
	}
	if t != nil {
		s.ActiveFlows = len(t.flows)
	}
	return s
}

// flowKey normalizes both directions to local and remote addresses and ports.
func flowKey(peer *Peer, src, dst netip.Addr, p packet.Payload, inbound, group bool) flow {
	k := flow{binding: peer.Binding, local: src, remote: dst, protocol: p.Proto}
	if !p.Later && len(p.Data) >= 4 && (p.Proto == 6 || p.Proto == 17) {
		k.localPort = binary.BigEndian.Uint16(p.Data)
		k.remotePort = binary.BigEndian.Uint16(p.Data[2:])
	}
	if inbound {
		k.local, k.remote = dst, src
		k.localPort, k.remotePort = k.remotePort, k.localPort
		k.groupDestination = group
	}
	if (p.Proto == 1 || p.Proto == 58) && len(p.Data) >= 8 {
		// Both ends may ping concurrently using the same identifier.
		k.localPort = binary.BigEndian.Uint16(p.Data[4:])
		k.echoInbound = inbound
	}
	k.forward = peer.Forwards(k.local, k.groupDestination)
	return k
}

// Recheck the initiating direction on policy changes, even for a reply.
func (t *Tracker) lookup(policy *Policy, peer *Peer, k *flow, now time.Time) (state, bool) {
	s, ok := t.flows[*k]
	if !ok {
		return state{}, false
	}
	if !now.Before(s.until) || s.revision != policy.revision && !policy.matches(peer, k, s.inbound, false) {
		delete(t.flows, *k)
		return state{}, false
	}
	return s, true
}

// An ICMP error is related only if it quotes a packet going the other way
// through the same authenticated member. Errors never extend a flow's life.
func (t *Tracker) related(policy *Policy, peer *Peer, outer *flow, quote []byte, inbound bool, now time.Time) bool {
	src, dst, ok := packet.Addresses(quote, true)
	if !ok || src.Is4() != outer.local.Is4() || src.Is4In6() || dst.Is4In6() {
		return false
	}
	p := packet.Transport(quote)
	if p.Fragment || len(p.Data) < 8 {
		return false
	}
	switch p.Proto {
	case 6, 17:
	case 1:
		if !src.Is4() || p.Data[0] != 8 || p.Data[1] != 0 {
			return false
		}
	case 58:
		if !src.Is6() || p.Data[0] != 128 || p.Data[1] != 0 {
			return false
		}
	default:
		return false
	}
	k := flowKey(peer, src, dst, p, !inbound, false)
	if k.forward != outer.forward || inbound && outer.local != src || !inbound && outer.remote != src {
		return false
	}
	_, found := t.lookup(policy, peer, &k, now)
	return found
}

type flowUpdate struct {
	idle                 time.Duration
	initialSYN, fin, rst bool
	echoReply, icmpError bool
}

// A valid transport header with zero idle time requires an explicit rule
// and cannot create or refresh a flow.
func transportUpdate(p packet.Payload) (flowUpdate, bool) {
	var u flowUpdate
	v := p.Data
	switch p.Proto {
	case 6:
		if len(v) < 20 || v[12]>>4 < 5 || int(v[12]>>4)*4 > len(v) {
			return u, false
		}
		u.initialSYN = v[13]&0x12 == 2
		u.fin, u.rst = v[13]&1 != 0, v[13]&4 != 0
		if v[13]&2 != 0 && (u.fin || u.rst) {
			return u, false
		}
		u.idle = packet.TCPIdleTimeout
	case 17:
		if len(v) < 8 {
			return u, false
		}
		length := int(binary.BigEndian.Uint16(v[4:]))
		if length < 8 || !p.Fragment && length != len(v) {
			return u, false
		}
		u.idle = 3 * time.Minute
	case 1, 58:
		if len(v) < 8 {
			return u, false
		}
		kind := v[0]
		ipv4 := p.Proto == 1
		if ipv4 {
			u.icmpError = kind == 3 || kind == 11 || kind == 12
			u.echoReply = kind == 0
		} else {
			u.icmpError = kind >= 1 && kind <= 4
			u.echoReply = kind == 129
		}
		if v[1] == 0 && (u.echoReply || ipv4 && kind == 8 || !ipv4 && kind == 128) {
			u.idle = 30 * time.Second
		}
	}
	return u, true
}

// Allow checks a validated inner IP packet. Only the final handoff commits
// state. Multicast, broadcast and fragments never establish flows.
func (t *Tracker) Allow(policy *Policy, peer *Peer, b []byte, inbound, group, commit bool, now time.Time) bool {
	src, dst, ok := packet.Addresses(b, false)
	if !ok || src.Is4In6() || dst.Is4In6() {
		return false
	}
	p := packet.Transport(b)
	if p.Data == nil || p.Fragment && len(p.Data) == 0 {
		return false
	}
	if p.Proto == 1 && !src.Is4() || p.Proto == 58 && !src.Is6() {
		return false
	}
	k := flowKey(peer, src, dst, p, inbound, group)
	if p.Later {
		return policy.matches(peer, &k, inbound, true)
	}
	update, valid := transportUpdate(p)
	if !valid {
		return false
	}
	if group || p.Fragment || update.idle == 0 {
		if update.icmpError && !group && !p.Fragment && t.related(policy, peer, &k, p.Data[8:], inbound, now) {
			return true
		}
		return policy.matches(peer, &k, inbound, false)
	}
	if update.echoReply {
		k.echoInbound = !inbound
		_, found := t.lookup(policy, peer, &k, now)
		return found || policy.matches(peer, &k, inbound, false)
	}
	s, found := t.lookup(policy, peer, &k, now)
	if !found || update.initialSYN {
		if !policy.matches(peer, &k, inbound, false) {
			return false
		}
		s = state{inbound: inbound}
	}

	if update.rst {
		if commit {
			delete(t.flows, k)
		}
		return true
	}
	if !found && len(t.flows) >= maxFlows {
		t.Expire(now)
		if len(t.flows) >= maxFlows {
			return false
		}
	}
	if !commit {
		return true
	}
	if t.flows == nil {
		t.flows = make(map[flow]state)
	}
	s.closing = s.closing || update.fin
	if s.closing {
		update.idle = 30 * time.Second
	}
	s.until = now.Add(update.idle)
	s.revision = policy.revision
	t.flows[k] = s
	return true
}
