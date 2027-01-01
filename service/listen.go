package service

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/internal/netlisten"
)

// Endpoints groups physical addresses by transport protocol.
type Endpoints struct {
	UDP, TCP []netip.AddrPort `yaml:",omitempty"`
}

// SameAddresses compares bindings in protocol order.
func (e *Endpoints) SameAddresses(other *Endpoints) bool {
	if e == nil || other == nil {
		return e == other
	}
	return slices.Equal(e.UDP, other.UDP) && slices.Equal(e.TCP, other.TCP)
}

// List returns UDP addresses followed by TCP addresses.
func (e Endpoints) List() []waysplice.Endpoint {
	all := make([]waysplice.Endpoint, 0, len(e.UDP)+len(e.TCP))
	for _, ap := range e.UDP {
		all = append(all, waysplice.Endpoint{Network: "udp", Address: ap})
	}
	for _, ap := range e.TCP {
		all = append(all, waysplice.Endpoint{Network: "tcp", Address: ap})
	}
	return all
}

// DefaultUDPPort is used on available address families when transport.listen is omitted.
const DefaultUDPPort = 4242

// ListenerConfig selects automatic UDP or explicit bindings. A nil listener
// uses [DefaultUDPPort]. An empty ListenerConfig permits outbound TCP and WebSockets only.
type ListenerConfig struct {
	Automatic bool     `yaml:",omitempty"`
	WS        []string `yaml:",omitempty"`
	Endpoints `yaml:",inline"`
}

func (l *ListenerConfig) validate() error {
	if l != nil && l.Automatic && len(l.UDP)+len(l.TCP)+len(l.WS) > 0 {
		return errors.New("transport.listen: automatic listeners cannot contain addresses")
	}
	return nil
}

// Equal compares the listener mode and explicit bindings.
func (l *ListenerConfig) Equal(other *ListenerConfig) bool {
	if l == nil || other == nil {
		return l == other
	}
	return l.Automatic == other.Automatic && l.SameAddresses(&other.Endpoints) && slices.Equal(l.WS, other.WS)
}

// DialOnly reports whether the node has no physical listeners.
func (l *ListenerConfig) DialOnly() bool {
	return l != nil && !l.Automatic && len(l.UDP)+len(l.TCP)+len(l.WS) == 0
}

// SupportsUDP reports whether an entrypoint has a matching listener family.
func (l *ListenerConfig) SupportsUDP(ip netip.Addr) bool {
	return l == nil || l.Automatic || slices.ContainsFunc(l.UDP, func(ap netip.AddrPort) bool { return ap.Addr().Is4() == ip.Is4() })
}

type transportBinding struct {
	waysplice.Endpoint
	path     string
	fallback netip.AddrPort
}

func (c *config) prepareListeners(forwards []forwardBinding) error {
	l := c.Transport.Listen
	if l == nil || l.Automatic {
		var port uint16
		if l == nil {
			port = DefaultUDPPort
		}
		l = &ListenerConfig{Endpoints: Endpoints{UDP: []netip.AddrPort{
			netip.AddrPortFrom(netip.IPv4Unspecified(), port),
			netip.AddrPortFrom(netip.IPv6Unspecified(), port),
		}}}
	}
	families := map[string]bool{}
	occupied := netlisten.Bindings{}
	bindings := make([]transportBinding, 0, len(l.TCP)+len(l.UDP)+len(l.WS))
	for _, ep := range l.List() {
		family := socketNetwork(ep.Network, ep.Address.Addr())
		if !ep.Address.IsValid() || ep.Address.Addr().Is4In6() || ep.Address.Addr().IsMulticast() || families[family] {
			return fmt.Errorf("transport.listen: invalid or duplicate %s listener", family)
		}
		families[family] = true
		occupied.Reserve(ep.Network, ep.Address)
		bindings = append(bindings, transportBinding{Endpoint: ep})
	}
	for i, raw := range l.WS {
		u, err := netlisten.ParseWebSocket(raw, true)
		if err != nil {
			return fmt.Errorf("transport.listen.ws[%d]: %w", i, err)
		}
		addr := netip.AddrPortFrom(u.IP, u.PortNumber)
		if !occupied.Reserve("tcp", addr) {
			return fmt.Errorf("transport.listen.ws[%d]: overlapping TCP binding", i)
		}
		bindings = append(bindings, transportBinding{
			Endpoint: waysplice.Endpoint{Network: "ws", Address: addr}, path: u.EscapedPath(),
		})
	}
	for _, b := range forwards {
		if b.Direction == ForwardHostToMesh && !occupied.Reserve(b.Protocol, b.Listen) {
			return fmt.Errorf("forwards: %s %s overlaps transport.listen", b.Protocol, b.Listen)
		}
	}
	if c.vpn {
		for _, b := range bindings {
			if p := b.Address.Port(); p != 0 && p < 1024 {
				return errors.New("VPN listener port must be zero or at least 1024")
			}
		}
	}
	for _, target := range []waysplice.Endpoint{
		{Network: "tcp", Address: c.Transport.TCPFallback},
		{Network: "udp", Address: c.Transport.UDPFallback},
	} {
		if target.Address == (netip.AddrPort{}) {
			continue
		}
		if !target.Valid() || c.cluster.Contains(target.Address.Addr().WithZone("")) ||
			!families[target.Network+"4"] && !families[target.Network+"6"] {
			return fmt.Errorf("transport.%s_fallback: expected a physical target and matching listener", target.Network)
		}
		for i := range bindings {
			b := &bindings[i]
			if b.Network != target.Network {
				continue
			}
			b.fallback = target.Address
			if err := b.checkFallback(); err != nil {
				return err
			}
		}
	}
	c.transportBindings = bindings
	return nil
}

// Wildcard binds also cover the host's other local addresses.
func (b transportBinding) checkFallback() error {
	local, target := b.Address.Addr().WithZone(""), b.fallback.Addr().WithZone("")
	if b.Address.Port() != b.fallback.Port() || local.BitLen() != target.BitLen() {
		return nil
	}
	self := local == target || local.IsUnspecified() && target.IsLoopback()
	if local.IsUnspecified() && !self {
		addresses, err := net.InterfaceAddrs()
		if err != nil {
			return err
		}
		self = slices.ContainsFunc(addresses, func(a net.Addr) bool {
			prefix, err := netip.ParsePrefix(a.String())
			return err == nil && prefix.Addr() == target
		})
	}
	if self {
		return fmt.Errorf("transport.%s_fallback: target points to own listener", b.Network)
	}
	return nil
}

func socketNetwork(protocol string, ip netip.Addr) string {
	if ip.Is4() {
		return protocol + "4"
	}
	return protocol + "6"
}
