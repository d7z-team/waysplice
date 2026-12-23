package waysplice

import (
	"context"
	"encoding/binary"
	"net/netip"

	ippacket "gopkg.d7z.net/waysplice/internal/packet"
)

// Only the final outgoing unicast path consumes hops. A probe runs outside
// the peer's send queue so one unresponsive relay cannot stall later traffic.
func (p *IPPort) applyRelayHops(ctx context.Context, s *session, packet *outboundPacket) error {
	b := packet.payload()
	hops := byte(len(s.path) - 2)
	ttl := b[7]
	if packet.source.Is4() {
		ttl = b[8]
		if ttl > hops {
			// RFC 1624: the changed word contains TTL and protocol.
			old := binary.BigEndian.Uint16(b[8:])
			b[8] -= hops
			sum := uint32(^binary.BigEndian.Uint16(b[10:])) + uint32(^old) + uint32(binary.BigEndian.Uint16(b[8:]))
			binary.BigEndian.PutUint16(b[10:], internetChecksum(nil, sum))
			return nil
		}
	} else if ttl > hops {
		b[7] -= hops
		return nil
	}
	if err := s.checkIPSubmission(ctx, packet, false); err != nil {
		return err
	}
	if ttl != 0 && mayReportExpiry(b) && s.n.circuitProbeRate.Allow() {
		// The probe may still quote the packet after the send queue advances.
		if s.n.tryTask(s.n.circuitProbeSlots, func() { p.probeExpiredPacket(s, packet, int(ttl)) }) {
			packet.pooled = false
		}
	}
	return ErrHopLimitExceeded
}

// A parsed unicast datagram can still be a fragment or an ICMP error.
// Inspect extension headers only on expiry, before allocating a probe.
func mayReportExpiry(b []byte) bool {
	if b[0]>>4 == 4 {
		header := int(b[0]&15) * 4
		if binary.BigEndian.Uint16(b[6:])&0x1fff != 0 || internetChecksum(b[:header], 0) != 0 {
			return false
		}
		if b[9] != 1 {
			return true
		}
		if len(b) < header+8 {
			return false
		}
		switch b[header] {
		case 0, 8, 13, 14, 15, 16, 17, 18:
			return true
		default:
			return false
		}
	}
	p := ippacket.Transport(b)
	if p.Data == nil || p.Later {
		return false
	}
	// ICMPv6 errors and redirects cannot trigger another error.
	return p.Proto != 58 || len(p.Data) >= 8 && p.Data[0] >= 128 && p.Data[0] != 137
}

// RFC 1812 and RFC 4443 limit the error including its outer header. Quote
// the original datagram, including options and the transport identifiers.
func (packet *outboundPacket) timeExceeded(relay netip.Addr, hop int) []byte {
	// The reply traverses the preceding relays in reverse order.
	remaining := byte(64 - (hop - 1))
	data := packet.payload()
	if relay.Is4() {
		b := make([]byte, min(576, 28+len(data)))
		b[0], b[8], b[9] = 0x45, remaining, 1
		binary.BigEndian.PutUint16(b[2:], uint16(len(b)))
		copy(b[12:16], relay.AsSlice())
		copy(b[16:20], packet.source.AsSlice())
		binary.BigEndian.PutUint16(b[10:], internetChecksum(b[:20], 0))
		b[20] = 11
		copy(b[28:], data)
		binary.BigEndian.PutUint16(b[22:], internetChecksum(b[20:], 0))
		return b
	}
	b := make([]byte, min(1280, 48+len(data)))
	b[0], b[6], b[7] = 0x60, 58, remaining
	binary.BigEndian.PutUint16(b[4:], uint16(len(b)-40))
	copy(b[8:24], relay.AsSlice())
	copy(b[24:40], packet.source.AsSlice())
	b[40] = 3
	copy(b[48:], data)
	// Source and destination precede ICMPv6. Add the other pseudo-header words.
	binary.BigEndian.PutUint16(b[42:], internetChecksum(b[8:], uint32(len(b)-40)+58))
	return b
}

func internetChecksum(data []byte, sum uint32) uint16 {
	for len(data) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(data))
		data = data[2:]
	}
	if len(data) > 0 {
		sum += uint32(data[0]) << 8
	}
	for sum > 0xffff {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}
