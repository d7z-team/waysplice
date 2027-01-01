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

	"gopkg.d7z.net/waysplice/internal/netlisten"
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
type ForwardRule struct {
	Direction, Protocol, Listen, Target string
	// ProxyProtocol is only valid for ForwardMeshToHost. UDP requires v2.
	ProxyProtocol portmap.ProxyProtocol `yaml:"proxy_protocol,omitempty"`
}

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

func validateForwardProtocols(rules []ForwardRule) error {
	for i, r := range rules {
		if r.Direction != ForwardMeshToHost && r.Direction != ForwardHostToMesh {
			return fmt.Errorf("forwards[%d].direction: expected %s or %s", i, ForwardMeshToHost, ForwardHostToMesh)
		}
		if r.Protocol != "udp" && r.Protocol != "tcp" {
			return fmt.Errorf("forwards[%d].protocol: expected tcp or udp", i)
		}
		if r.ProxyProtocol == "" {
			continue
		}
		if r.Direction != ForwardMeshToHost {
			return fmt.Errorf("forwards[%d].proxy_protocol: requires %s", i, ForwardMeshToHost)
		}
		if err := r.ProxyProtocol.Validate(r.Protocol); err != nil {
			return fmt.Errorf("forwards[%d].proxy_protocol: %w", i, err)
		}
	}
	return nil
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

// A binding has concrete IPs but may still request an ephemeral port.
type forwardBinding localapi.ForwardStatus

func parseForwardBindings(rules []ForwardRule, local pki.Addresses, anycast []netip.Addr) ([]forwardBinding, error) {
	if len(rules) == 0 {
		return nil, nil
	}
	if err := validateForwardProtocols(rules); err != nil {
		return nil, err
	}
	bindings := make([]forwardBinding, 0, len(rules))
	hostListeners, meshListeners := netlisten.Bindings{}, netlisten.Bindings{}
	for i, r := range rules {
		mesh := r.Direction == ForwardMeshToHost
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
		listeners := hostListeners
		if mesh {
			listeners = meshListeners
		}
		for _, ap := range addrs {
			if !listeners.Reserve(r.Protocol, ap) {
				return nil, fmt.Errorf("forwards[%d].listen: duplicate %s", i, ap)
			}
			bindings = append(bindings, forwardBinding{
				Direction: r.Direction, Protocol: r.Protocol, Listen: ap, Target: target, ProxyProtocol: r.ProxyProtocol,
			})
		}
	}
	return bindings, nil
}

type boundForward struct {
	status   localapi.ForwardStatus
	listener io.Closer
	run      func() error
}

func (b forwardBinding) open(ctx context.Context, network *waysplicegvisor.Network, timeouts Forwarding) (boundForward, error) {
	mesh := b.Direction == ForwardMeshToHost
	dialContext := network.DialContext
	if mesh {
		dialContext = (&net.Dialer{}).DialContext
	}
	target := b.Target.String()
	dial := func(ctx context.Context) (net.Conn, error) {
		return dialContext(ctx, b.Protocol, target)
	}
	lc := net.ListenConfig{}
	family := socketNetwork(b.Protocol, b.Listen.Addr())
	f := boundForward{status: localapi.ForwardStatus(b)}
	var addr netip.AddrPort
	var err error
	if b.Protocol == "tcp" {
		var l net.Listener
		if mesh {
			l, err = network.ListenTCP(b.Listen)
		} else {
			l, err = lc.Listen(ctx, family, b.Listen.String())
		}
		if err != nil {
			return f, err
		}
		f.listener = l
		opts := portmap.TCPOptions{IdleTimeout: timeouts.TCPIdleTimeout, ProxyProtocol: b.ProxyProtocol}
		f.run = func() error { return portmap.ServeTCP(ctx, l, dial, opts) }
		addr = l.Addr().(*net.TCPAddr).AddrPort()
	} else {
		var pc net.PacketConn
		if mesh {
			pc, err = network.ListenUDP(b.Listen)
		} else {
			pc, err = lc.ListenPacket(ctx, family, b.Listen.String())
		}
		if err != nil {
			return f, err
		}
		f.listener = pc
		opts := portmap.UDPOptions{IdleTimeout: timeouts.UDPIdleTimeout, ProxyProtocol: b.ProxyProtocol}
		f.run = func() error { return portmap.ServeUDP(ctx, pc, dial, opts) }
		addr = pc.LocalAddr().(*net.UDPAddr).AddrPort()
	}
	f.status.Listen = netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port())
	return f, nil
}
