package service

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"gopkg.d7z.net/waysplice/pki"
	"gopkg.d7z.net/waysplice/portmap"
	"gopkg.d7z.net/waysplice/service/localapi"
	"gopkg.d7z.net/waysplice/waysplicegvisor"
)

// Forwarding directions are relative to the local host.
const (
	ForwardMeshToHost = "mesh_to_host"
	ForwardHostToMesh = "host_to_mesh"
)

// ForwardRule maps a TCP or UDP listener to a service across the mesh boundary.
// Use ForwardMeshToHost or ForwardHostToMesh for Direction in Go.
type ForwardRule struct{ Direction, Protocol, Listen, Target string }

// Forwarding sets the idle timeouts shared by all port mappings.
// Zero selects the corresponding portmap default.
type Forwarding struct {
	TCPIdleTimeout time.Duration `yaml:"tcp_idle_timeout,omitempty"`
	UDPIdleTimeout time.Duration `yaml:"udp_idle_timeout,omitempty"`
}

// Validate checks the timeouts, including inactive client settings.
func (o *Forwarding) Validate() error {
	if o == nil {
		return nil
	}
	if o.TCPIdleTimeout < 0 {
		return errors.New("forwarding.tcp_idle_timeout must be non-negative")
	}
	if o.UDPIdleTimeout < 0 {
		return errors.New("forwarding.udp_idle_timeout must be non-negative")
	}
	return nil
}

// UnmarshalYAML normalizes direction aliases at the configuration boundary.
func (r *ForwardRule) UnmarshalYAML(decode func(any) error) error {
	type rule ForwardRule
	if err := decode((*rule)(r)); err != nil {
		return err
	}
	switch r.Direction {
	case "in", ForwardMeshToHost:
		r.Direction = ForwardMeshToHost
	case "out", ForwardHostToMesh:
		r.Direction = ForwardHostToMesh
	default:
		return fmt.Errorf("forward direction: expected in (%s) or out (%s)", ForwardMeshToHost, ForwardHostToMesh)
	}
	return nil
}

type forwardBinding struct {
	ListenOnMesh   bool
	Protocol       string
	Listen, Target netip.AddrPort
}

type listenPort struct {
	port            uint16
	mesh, udp, ipv6 bool
}

type listenAddresses struct {
	first  netip.Addr
	others map[netip.Addr]bool
}

type forwardListeners map[listenPort]listenAddresses

// An unspecified address covers its entire family. Port zero requests
// a free port from the socket implementation for each listener.
func (listeners forwardListeners) reserve(b forwardBinding) bool {
	if b.Listen.Port() == 0 {
		return true
	}
	addr := b.Listen.Addr()
	key := listenPort{b.Listen.Port(), b.ListenOnMesh, b.Protocol == "udp", addr.Is6()}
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

// ValidateForwards checks bind addresses against a member or a cluster template.
func (info *ProfileInfo) ValidateForwards(rules []ForwardRule) error {
	local := info.Member.Addresses
	if info.TemplateCluster != nil {
		local = templateAddresses(*info.TemplateCluster, rules, info.Imports, info.PathPolicy, info.Settings(NodeOverrides{}).KeepalivePeers)
	}
	_, err := parseForwardBindings(rules, local, info.AnycastIPs)
	return err
}

func parseForwardBindings(rules []ForwardRule, local pki.Addresses, anycast []netip.Addr) ([]forwardBinding, error) {
	if len(rules) == 0 {
		return nil, nil
	}
	bindings := make([]forwardBinding, 0, len(rules))
	listeners := make(forwardListeners, len(rules))
	for i, r := range rules {
		mesh := r.Direction == ForwardMeshToHost
		if !mesh && r.Direction != ForwardHostToMesh {
			return nil, fmt.Errorf("forwards[%d].direction: expected %s or %s", i, ForwardMeshToHost, ForwardHostToMesh)
		}
		if r.Protocol != "udp" && r.Protocol != "tcp" {
			return nil, fmt.Errorf("forwards[%d].protocol: expected tcp or udp", i)
		}
		var pair [2]netip.AddrPort
		addrs := pair[:0]
		if port, short := strings.CutPrefix(r.Listen, ":"); mesh && short {
			p, err := strconv.ParseUint(port, 10, 16)
			if err != nil || p == 0 {
				return nil, fmt.Errorf("forwards[%d].listen: expected a port in 1..65535", i)
			}
			addrs = append(addrs, netip.AddrPortFrom(local.IPv4, uint16(p)), netip.AddrPortFrom(local.IPv6, uint16(p)))
		} else {
			ap, err := netip.ParseAddrPort(r.Listen)
			addr := ap.Addr()
			unassigned := mesh && addr != local.IPv4 && addr != local.IPv6 && !slices.Contains(anycast, addr)
			if err != nil || addr.Is4In6() || addr.IsMulticast() || unassigned {
				return nil, fmt.Errorf("forwards[%d].listen: invalid bind address %q", i, r.Listen)
			}
			addrs = append(addrs, ap)
		}
		target, err := netip.ParseAddrPort(r.Target)
		ip := target.Addr()
		unicast := ip.IsGlobalUnicast() || ip.IsLoopback() || ip.IsLinkLocalUnicast()
		if err != nil || target.Port() == 0 || !unicast || ip.Is4In6() || !mesh && ip.Zone() != "" {
			return nil, fmt.Errorf("forwards[%d].target: invalid service %q", i, r.Target)
		}
		for _, ap := range addrs {
			b := forwardBinding{mesh, r.Protocol, ap, target}
			if !listeners.reserve(b) {
				return nil, fmt.Errorf("forwards[%d].listen: duplicate %s", i, ap)
			}
			bindings = append(bindings, b)
		}
	}
	return bindings, nil
}

type boundForward struct {
	status   localapi.ForwardStatus
	listener io.Closer
	run      func() error
}

func (o Forwarding) open(ctx context.Context, b forwardBinding, n *waysplicegvisor.Network) (boundForward, error) {
	dialContext := n.DialContext
	direction := ForwardHostToMesh
	if b.ListenOnMesh {
		dialContext = (&net.Dialer{}).DialContext
		direction = ForwardMeshToHost
	}
	target := b.Target.String()
	dial := func(ctx context.Context) (net.Conn, error) {
		return dialContext(ctx, b.Protocol, target)
	}
	lc := net.ListenConfig{}
	family := socketNetwork(b.Protocol, b.Listen.Addr())
	var f boundForward
	var addr netip.AddrPort
	var err error
	if b.Protocol == "tcp" {
		var l net.Listener
		if b.ListenOnMesh {
			l, err = n.ListenTCP(b.Listen)
		} else {
			l, err = lc.Listen(ctx, family, b.Listen.String())
		}
		if err != nil {
			return f, err
		}
		f.listener = l
		f.run = func() error { return portmap.ServeTCP(ctx, l, dial, portmap.TCPOptions{IdleTimeout: o.TCPIdleTimeout}) }
		addr = l.Addr().(*net.TCPAddr).AddrPort()
	} else {
		var pc net.PacketConn
		if b.ListenOnMesh {
			pc, err = n.ListenUDP(b.Listen)
		} else {
			pc, err = lc.ListenPacket(ctx, family, b.Listen.String())
		}
		if err != nil {
			return f, err
		}
		f.listener = pc
		f.run = func() error {
			return portmap.ServeUDP(ctx, pc, dial, portmap.UDPOptions{IdleTimeout: o.UDPIdleTimeout})
		}
		addr = pc.LocalAddr().(*net.UDPAddr).AddrPort()
	}
	f.status = localapi.ForwardStatus{
		Direction: direction, Protocol: b.Protocol, Listen: netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port()), Target: b.Target,
	}
	return f, nil
}
