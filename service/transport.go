package service

import (
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/meshwire"
	"gopkg.d7z.net/waysplice/portmap"
	"gopkg.d7z.net/waysplice/portshare"

	"golang.org/x/net/netutil"
)

// ErrInterfaceUnavailable indicates that the physical interface or default
// route changed or became unavailable. Restart the service to select an uplink.
var ErrInterfaceUnavailable = errors.New("transport interface unavailable")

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

func (c *config) prepareTransport(forwards []forwardBinding) error {
	t := &c.opts.Transport
	t.AdvertiseEndpoints = c.Transport.Advertise.List()
	t.HideEndpoints = c.Transport.HideEndpoints
	protocols, err := meshwire.ResolveALPN(c.Transport.ALPN, c.opts.Auth.ClusterCA)
	if err != nil {
		return fmt.Errorf("transport.alpn: %w", err)
	}
	t.ALPN = protocols
	c.opts.UpstreamPeer = c.UpstreamPeer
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
	if err := c.prepareListeners(forwards); err != nil {
		return err
	}
	contacts, err := c.parseStaticPeers(c.cluster, c.identity.ID)
	if err != nil {
		return err
	}
	c.StaticPeers = contacts.ordered
	c.opts.Auth.TrustedEndpoints = contacts.endpoints
	c.opts.Auth.TrustedWebSockets = contacts.webSockets
	return nil
}

func (c *config) hostDialer() *net.Dialer {
	d := &net.Dialer{Control: c.host.SocketControl}
	if d.Control != nil {
		d.Resolver = &net.Resolver{PreferGo: true, Dial: (&net.Dialer{Control: d.Control}).DialContext}
	}
	return d
}

type transportServer struct {
	io.Closer
	serve func(*Service) error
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
	if c.host.LookupIP != nil {
		opts.Transport.LookupIP = func(ctx context.Context, _, host string) ([]netip.Addr, error) {
			return c.host.LookupIP(ctx, dialer, host)
		}
	} else if dialer.Resolver != nil {
		opts.Transport.LookupIP = dialer.Resolver.LookupNetIP
	}
	if c.host.DialTCP != nil {
		opts.Transport.DialTCP = func(ctx context.Context, network, address string) (net.Conn, error) {
			return c.host.DialTCP(ctx, dialer, network, address)
		}
	} else if dialer.Control != nil {
		opts.Transport.DialTCP = dialer.DialContext
	}
	lc := net.ListenConfig{Control: dialer.Control}
	implicit := c.Transport.Listen == nil || c.Transport.Listen.Automatic
	for _, b := range c.transportBindings {
		server, err := b.listen(ctx, &lc, &opts.Transport)
		if err != nil {
			// Only implicit UDP listeners can skip an unavailable family.
			if implicit && (errors.Is(err, syscall.EAFNOSUPPORT) || errors.Is(err, syscall.EPROTONOSUPPORT)) {
				c.skippedUDP = b.Address
				continue
			}
			return nil, fmt.Errorf("transport.listen.%s: %w", b.Network, err)
		}
		owned = append(owned, server.Closer)
		if server.serve != nil {
			c.servers = append(c.servers, server)
		}
		// A dynamically assigned port can coincide with the fallback.
		if b.fallback.IsValid() {
			if err := b.checkFallback(); err != nil {
				return nil, err
			}
		}
		c.listeners = append(c.listeners, b.Endpoint)
		c.logger.Printf("transport %s %s%s", b.Network, b.Address, b.path)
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

// listen records the actual port. Plain sockets pass to the node, while
// shared sockets and HTTP listeners also need a service task.
func (b *transportBinding) listen(ctx context.Context, lc *net.ListenConfig, t *waysplice.TransportOptions) (transportServer, error) {
	var dial portmap.Dial
	if target := b.fallback; target.IsValid() {
		dialContext := (&net.Dialer{Control: lc.Control}).DialContext
		if target.Addr().IsLoopback() {
			dialContext = (&net.Dialer{}).DialContext
		} else if b.Network == "tcp" && t.DialTCP != nil {
			dialContext = t.DialTCP
		}
		network, address := socketNetwork(b.Network, target.Addr()), target.String()
		dial = func(ctx context.Context) (net.Conn, error) { return dialContext(ctx, network, address) }
	}

	ip := b.Address.Addr()
	var server transportServer
	if b.Network == "udp" {
		pc, err := lc.ListenPacket(ctx, socketNetwork("udp", ip), b.Address.String())
		if err != nil {
			return server, err
		}
		b.Address = pc.LocalAddr().(*net.UDPAddr).AddrPort()
		server.Closer = pc
		if dial != nil {
			share, err := portshare.NewUDP(pc, t.ALPN)
			if err != nil {
				pc.Close()
				return server, err
			}
			pc, server.Closer = share.Mesh(), share
			server.serve = func(s *Service) error { return portmap.ServeUDP(s.ctx, share.Other(), dial, portmap.UDPOptions{}) }
		}
		if ip.Is4() {
			t.UDP4 = pc
		} else {
			t.UDP6 = pc
		}
		return server, nil
	}

	l, err := lc.Listen(ctx, socketNetwork("tcp", ip), b.Address.String())
	if err != nil {
		return server, err
	}
	b.Address = l.Addr().(*net.TCPAddr).AddrPort()
	server.Closer = l
	if b.Network == "ws" {
		server.serve = func(s *Service) error { return s.serveWebSocket(l, b.path) }
		return server, nil
	}
	if dial != nil {
		share, err := portshare.NewTCP(l, t.ALPN)
		if err != nil {
			l.Close()
			return server, err
		}
		l, server.Closer = share.Mesh(), share
		server.serve = func(s *Service) error { return portmap.ServeTCP(s.ctx, share.Other(), dial, portmap.TCPOptions{}) }
	}
	if ip.Is4() {
		t.TCP4 = l
	} else {
		t.TCP6 = l
	}
	return server, nil
}

func (s *Service) serveWebSocket(l net.Listener, path string) error {
	timeout := cmp.Or(s.config.DialTimeout, waysplice.DefaultDialTimeout)
	srv := &http.Server{
		ReadHeaderTimeout: timeout, WriteTimeout: timeout, IdleTimeout: timeout, MaxHeaderBytes: 16 << 10,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.EscapedPath() != path || r.URL.RawQuery != "" || r.URL.ForceQuery {
				http.NotFound(w, r)
				return
			}
			s.node.ServeWebSocket(w, r)
		}),
	}
	stop := context.AfterFunc(s.ctx, func() { srv.Close() })
	defer stop()
	defer srv.Close()
	return srv.Serve(netutil.LimitListener(l, cmp.Or(s.config.MaxSessions, waysplice.DefaultMaxSessions)))
}

// maintainContact reconnects a configured physical contact after a partition.
func maintainContact[T any](ctx context.Context, logger *log.Logger, address string, contact T,
	needed func(waysplice.PeerID, T) bool, connect func(context.Context, T) (waysplice.PeerID, error),
) {
	var peer waysplice.PeerID
	delay := time.Second
	for ctx.Err() == nil {
		wait := time.Second
		if peer == (waysplice.PeerID{}) || needed(peer, contact) {
			id, err := connect(ctx, contact)
			if ctx.Err() != nil {
				return
			}
			if err != nil {
				logger.Printf("connect %s: %v", address, err)
				delay = min(30*time.Second, delay*2)
				wait = delay*3/4 + rand.N(delay/4)
			} else {
				if peer != id || delay > time.Second {
					logger.Printf("connected %s at %s", id, address)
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
