// Package packet decodes inner IP headers shared by routing and filtering.
package packet

import (
	"encoding/binary"
	"net/netip"
	"time"
)

// TCPIdleTimeout keeps a route binding alive for the lifetime of idle TCP firewall state.
const TCPIdleTimeout = 12 * time.Minute

// ValidMulticastGroup excludes interface zones and reserved IPv6 multicast scopes.
func ValidMulticastGroup(a netip.Addr) bool {
	if !a.IsMulticast() || a.Zone() != "" {
		return false
	}
	if a.Is6() {
		scope := a.As16()[1] & 15
		return scope != 0 && scope != 15
	}
	return true
}

// Addresses validates the IP envelope. ICMP quotations may end before the declared length.
func Addresses(b []byte, quoted bool) (src, dst netip.Addr, ok bool) {
	if len(b) == 0 {
		return
	}
	var size int
	switch b[0] >> 4 {
	case 4:
		h := int(b[0]&15) * 4
		if h < 20 || h > len(b) {
			return
		}
		size = int(binary.BigEndian.Uint16(b[2:]))
		if size < h {
			return
		}
		src = netip.AddrFrom4([4]byte(b[12:16]))
		dst = netip.AddrFrom4([4]byte(b[16:20]))
	case 6:
		if len(b) < 40 {
			return
		}
		size = 40 + int(binary.BigEndian.Uint16(b[4:]))
		src = netip.AddrFrom16([16]byte(b[8:24]))
		dst = netip.AddrFrom16([16]byte(b[24:40]))
	default:
		return
	}
	return src, dst, size == len(b) || quoted && size >= len(b)
}

// Payload describes the transport header, if present. FragmentProto identifies
// every fragment of a datagram even if the first carries more extensions.
type Payload struct {
	Proto, FragmentProto byte
	Data                 []byte
	Fragment, Later      bool
}

// Transport requires a validated IP envelope. A nil Data indicates malformed headers.
func Transport(b []byte) Payload {
	if b[0]>>4 == 4 {
		bits := binary.BigEndian.Uint16(b[6:])
		data := b[int(b[0]&15)*4:]
		if bits&0x2000 != 0 && len(data)%8 != 0 {
			return Payload{}
		}
		return Payload{Proto: b[9], FragmentProto: b[9], Fragment: bits&0x3fff != 0, Later: bits&0x1fff != 0, Data: data}
	}
	p := Payload{Proto: b[6], Data: b[40:]}
	for depth := 0; ; depth++ {
		v := p.Data
		switch p.Proto {
		case 0, 43, 60, 51, 44:
		default:
			return p
		}
		if len(v) < 8 || depth >= 8 {
			return Payload{}
		}
		size := (int(v[1]) + 1) * 8
		switch p.Proto {
		case 44:
			if p.Fragment || v[3]&1 != 0 && len(v)%8 != 0 {
				return Payload{}
			}
			p.Fragment = true
			p.FragmentProto = v[0]
			p.Later = binary.BigEndian.Uint16(v[2:])&0xfff8 != 0
			size = 8
		case 51:
			size = (int(v[1]) + 2) * 4
			if size < 12 {
				return Payload{}
			}
		}
		if size > len(v) {
			return Payload{}
		}
		p.Proto, p.Data = v[0], v[size:]
		if p.Later {
			return p
		}
	}
}
