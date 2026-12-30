package service

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"math/rand/v2"
	"net"
	"net/netip"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"

	"gopkg.d7z.net/waysplice"
)

// ErrInterfaceUnavailable indicates that the physical interface or default
// route changed or became unavailable. Restart the service to select an uplink.
var ErrInterfaceUnavailable = errors.New("transport interface unavailable")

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
// uses [DefaultUDPPort]. An empty ListenerConfig permits outbound TCP only.
type ListenerConfig struct {
	Automatic bool `yaml:",omitempty"`
	Endpoints `yaml:",inline"`
}

func (l *ListenerConfig) validate() error {
	if l != nil && l.Automatic && len(l.UDP)+len(l.TCP) > 0 {
		return errors.New("transport.listen: automatic listeners cannot contain addresses")
	}
	return nil
}

// Equal compares the listener mode and explicit bindings.
func (l *ListenerConfig) Equal(other *ListenerConfig) bool {
	if l == nil || other == nil {
		return l == other
	}
	return l.Automatic == other.Automatic && l.SameAddresses(&other.Endpoints)
}

// DialOnly reports whether the node can only initiate outbound TCP connections.
func (l *ListenerConfig) DialOnly() bool {
	return l != nil && !l.Automatic && len(l.UDP)+len(l.TCP) == 0
}

// SupportsUDP reports whether an entrypoint has a matching listener family.
func (l *ListenerConfig) SupportsUDP(ip netip.Addr) bool {
	return l == nil || l.Automatic || slices.ContainsFunc(l.UDP, func(ap netip.AddrPort) bool { return ap.Addr().Is4() == ip.Is4() })
}

// Only implicit bindings may skip an unavailable address family.
func (l *ListenerConfig) bindings() (endpoints []waysplice.Endpoint, implicit bool) {
	if l != nil && !l.Automatic {
		return l.List(), false
	}
	var port uint16
	if l == nil {
		port = DefaultUDPPort
	}
	return []waysplice.Endpoint{
		{Network: "udp", Address: netip.AddrPortFrom(netip.IPv4Unspecified(), port)},
		{Network: "udp", Address: netip.AddrPortFrom(netip.IPv6Unspecified(), port)},
	}, true
}

var tlsGroups = []tls.CurveID{
	tls.CurveP256, tls.CurveP384, tls.CurveP521, tls.X25519,
	tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, tls.MLKEM1024,
}

// TLSGroups lists the key exchange groups accepted by transport.curve_preferences.
func TLSGroups() []string {
	names := make([]string, len(tlsGroups))
	for i, group := range tlsGroups {
		names[i] = group.String()
	}
	return names
}

func (c *config) prepareTransport() error {
	t := &c.opts.Transport
	t.AdvertiseEndpoints = c.Transport.Advertise.List()
	t.HideEndpoints = c.Transport.HideEndpoints
	t.ALPN = c.Transport.ALPN
	c.opts.KeepalivePeers = c.KeepalivePeers
	c.opts.DialTimeout = c.DialTimeout
	c.opts.Probe.Interval = c.Probe.Interval
	c.opts.Probe.FailureThreshold = c.Probe.FailureThreshold

	for _, name := range c.Transport.CurvePreferences {
		i := slices.IndexFunc(tlsGroups, func(g tls.CurveID) bool { return g.String() == name })
		if i < 0 {
			return fmt.Errorf("transport.curve_preferences: unknown TLS group %q", name)
		}
		t.CurvePreferences = append(t.CurvePreferences, tlsGroups[i])
	}
	name := c.Transport.Interface
	if name != "" || c.Transport.SocketMark != 0 {
		if runtime.GOOS != "linux" {
			return errors.New("transport.interface and transport.socket_mark require Linux")
		}
		if c.host.SocketControl != nil {
			return errors.New("SocketControl conflicts with transport.interface and transport.socket_mark")
		}
		if len(name) > 15 || name == "." || name == ".." || strings.ContainsAny(name, "/: \t\n\r\x00") {
			return errors.New("transport.interface: invalid Linux interface name")
		}
	}
	if c.Transport.Listen != nil {
		seen := map[string]bool{}
		for _, ep := range c.Transport.Listen.List() {
			family := socketNetwork(ep.Network, ep.Address.Addr())
			if !ep.Address.IsValid() || ep.Address.Addr().Is4In6() || ep.Address.Addr().IsMulticast() || seen[family] {
				return fmt.Errorf("transport.listen: invalid or duplicate %s listener", family)
			}
			if c.vpn && ep.Address.Port() != 0 && ep.Address.Port() < 1024 {
				return errors.New("VPN listener port must be zero or at least 1024")
			}
			seen[family] = true
		}
	}
	peers, err := staticEndpoints(c.StaticPeers, c.cluster)
	if err != nil {
		return err
	}
	for _, ep := range peers {
		if ep.Network == "udp" && !c.Transport.Listen.SupportsUDP(ep.Address.Addr()) {
			return fmt.Errorf("static_peers: missing UDP listener for udp://%s", ep.Address)
		}
	}
	c.opts.Auth.TrustedEndpoints = peers
	return nil
}

func socketNetwork(protocol string, ip netip.Addr) string {
	if ip.Is4() {
		return protocol + "4"
	}
	return protocol + "6"
}

func (c *config) hostDialer() *net.Dialer {
	d := &net.Dialer{Control: c.host.SocketControl}
	if d.Control != nil {
		d.Resolver = &net.Resolver{PreferGo: true, Dial: (&net.Dialer{Control: d.Control}).DialContext}
	}
	return d
}

// newNode owns the transport sockets until New succeeds.
func (c *config) newNode(ctx context.Context, check bool) (*waysplice.Node, error) {
	opts := c.opts
	if check {
		return waysplice.New(ctx, opts)
	}
	var owned []io.Closer
	defer func() {
		for _, resource := range owned {
			resource.Close()
		}
	}()
	if c.host.Profile == nil {
		opts.Auth.RevocationCacheDir = filepath.Join(filepath.Dir(c.path), ".waysplice", "revocation")
	}
	dialer := c.hostDialer()
	lc := net.ListenConfig{Control: dialer.Control}
	if c.host.DialTCP != nil {
		opts.Transport.DialTCP = func(ctx context.Context, network, address string) (net.Conn, error) {
			return c.host.DialTCP(ctx, dialer, network, address)
		}
	} else if dialer.Control != nil {
		opts.Transport.DialTCP = dialer.DialContext
	}
	bindings, implicit := c.Transport.Listen.bindings()
	for _, ep := range bindings {
		family := socketNetwork(ep.Network, ep.Address.Addr())
		if ep.Network == "udp" {
			pc, err := lc.ListenPacket(ctx, family, ep.Address.String())
			if err != nil {
				if implicit && (errors.Is(err, syscall.EAFNOSUPPORT) || errors.Is(err, syscall.EPROTONOSUPPORT)) {
					c.skippedUDP = ep.Address
					continue
				}
				return nil, err
			}
			owned = append(owned, pc)
			ep.Address = pc.LocalAddr().(*net.UDPAddr).AddrPort()
			if ep.Address.Addr().Is4() {
				opts.Transport.UDP4 = pc
			} else {
				opts.Transport.UDP6 = pc
			}
		} else {
			l, err := lc.Listen(ctx, family, ep.Address.String())
			if err != nil {
				return nil, err
			}
			owned = append(owned, l)
			ep.Address = l.Addr().(*net.TCPAddr).AddrPort()
			if ep.Address.Addr().Is4() {
				opts.Transport.TCP4 = l
			} else {
				opts.Transport.TCP6 = l
			}
		}
		c.logger.Printf("transport %s %s", ep.Network, ep.Address)
		c.listeners = append(c.listeners, ep)
	}
	if implicit && len(owned) == 0 {
		return nil, errors.New("no supported UDP address family")
	}
	node, err := waysplice.New(ctx, opts)
	if err == nil {
		owned = nil
	}
	return node, err
}

type contactNode interface {
	EndpointDialNeeded(waysplice.PeerID, waysplice.Endpoint) bool
	ConnectEndpoint(context.Context, waysplice.Endpoint) (waysplice.PeerID, error)
}

// maintainContact reconnects a configured physical contact after a partition.
func maintainContact(ctx context.Context, node contactNode, ep waysplice.Endpoint, logger *log.Logger) {
	var peer waysplice.PeerID
	delay := time.Second
	for ctx.Err() == nil {
		wait := time.Second
		if peer != (waysplice.PeerID{}) && !node.EndpointDialNeeded(peer, ep) {
			delay = time.Second
		} else {
			id, err := node.ConnectEndpoint(ctx, ep)
			if ctx.Err() != nil {
				return
			}
			if err != nil {
				logger.Printf("connect %s://%s: %v", ep.Network, ep.Address, err)
				delay = min(30*time.Second, delay*2)
				wait = delay*3/4 + rand.N(delay/4)
			} else {
				if peer != id || delay > time.Second {
					logger.Printf("connected %s at %s://%s", id, ep.Network, ep.Address)
				}
				peer = id
				delay = time.Second
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}
