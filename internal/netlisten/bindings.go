package netlisten

import "net/netip"

type listenPort struct {
	port      uint16
	udp, ipv6 bool
}

type listenAddresses struct {
	first  netip.Addr
	others map[netip.Addr]bool
}

// Bindings tracks TCP and UDP listeners in one network namespace.
type Bindings map[listenPort]listenAddresses

// Reserve reports whether a listener can be added. Wildcards cover their
// address family. Each port zero requests a separate ephemeral port.
func (listeners Bindings) Reserve(protocol string, address netip.AddrPort) bool {
	if address.Port() == 0 {
		return true
	}
	addr := address.Addr()
	key := listenPort{address.Port(), protocol == "udp", addr.Is6()}
	seen, used := listeners[key]
	switch {
	case !used:
		seen.first = addr
	case addr.IsUnspecified(), seen.first.IsUnspecified(), seen.first == addr, seen.others[addr]:
		return false
	default:
		if seen.others == nil {
			seen.others = make(map[netip.Addr]bool)
		}
		seen.others[addr] = true
	}
	listeners[key] = seen
	return true
}
