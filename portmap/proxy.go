package portmap

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"strconv"
)

// ProxyProtocol selects the PROXY header sent to the target. The zero value disables it.
type ProxyProtocol string

const (
	ProxyV1 ProxyProtocol = "v1"
	ProxyV2 ProxyProtocol = "v2"
)

// Validate checks the version for a TCP or UDP listener.
func (v ProxyProtocol) Validate(network string) error {
	switch network {
	case "tcp":
		if v != "" && v != ProxyV1 && v != ProxyV2 {
			return errors.New("TCP PROXY protocol must be v1 or v2")
		}
	case "udp":
		if v != "" && v != ProxyV2 {
			return errors.New("UDP PROXY protocol must be v2")
		}
	default:
		return errors.New("expected tcp or udp")
	}
	return nil
}

const (
	proxyV1MaxHeader = 108
	proxyV2Signature = "\r\n\r\n\x00\r\nQUIT\n"
	proxyV2FixedLen  = len(proxyV2Signature) + 4
	proxyV2Command   = 0x21
	proxyStream      = 0x01
	proxyDatagram    = 0x02
)

func proxyV2AddressBlock(ip netip.Addr) (family byte, size int) {
	if ip.Unmap().Is4() {
		return 0x10, 12
	}
	return 0x20, 36
}

func (v ProxyProtocol) appendHeader(buf []byte, transport byte, src, dst netip.AddrPort) []byte {
	from, to := src.Addr().Unmap(), dst.Addr().Unmap()
	if !from.IsValid() || from.BitLen() != to.BitLen() || from.IsUnspecified() || to.IsUnspecified() {
		return nil
	}
	if v == ProxyV1 {
		buf = append(buf, "PROXY TCP"...)
		if from.Is4() {
			buf = append(buf, '4', ' ')
		} else {
			buf = append(buf, '6', ' ')
		}
		buf = from.WithZone("").AppendTo(buf)
		buf = to.WithZone("").AppendTo(append(buf, ' '))
		buf = strconv.AppendUint(append(buf, ' '), uint64(src.Port()), 10)
		buf = strconv.AppendUint(append(buf, ' '), uint64(dst.Port()), 10)
		return append(buf, '\r', '\n')
	}

	family, size := proxyV2AddressBlock(from)
	buf = append(buf, proxyV2Signature...)
	buf = append(buf, proxyV2Command, family|transport)
	buf = binary.BigEndian.AppendUint16(buf, uint16(size))
	buf = append(buf, from.AsSlice()...)
	buf = append(buf, to.AsSlice()...)
	buf = binary.BigEndian.AppendUint16(buf, src.Port())
	return binary.BigEndian.AppendUint16(buf, dst.Port())
}
