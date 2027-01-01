// Package service runs a mesh node from YAML or an in-memory profile.
package service

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"syscall"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/internal/ipdevice"
	"gopkg.d7z.net/waysplice/internal/localsocket"
	"gopkg.d7z.net/waysplice/service/localapi"
	"gopkg.d7z.net/waysplice/waysplicegvisor"
	"gopkg.d7z.net/waysplice/waysplicetun"
)

// Options connects a deployment to its host. The zero value uses the system network.
type Options struct {
	// Profile supplies one immutable deployment snapshot per Check, Start or Reload.
	// In this mode path is unused and no paths from the deployment are opened.
	Profile func() *Profile
	// KeyPassword is called when Check, Start or Reload loads an encrypted node key.
	KeyPassword func() (string, error)
	// DialTCP overrides physical TCP dialing, including hostname resolution
	// for revocation requests. The dialer carries the host socket policy.
	DialTCP func(context.Context, *net.Dialer, string, string) (net.Conn, error)
	// LookupIP resolves WebSocket names using the physical network's DNS.
	LookupIP func(context.Context, *net.Dialer, string) ([]netip.Addr, error)
	// ConfigureLink applies host settings to a native TUN device.
	ConfigureLink waysplicetun.ConfigureLink
	// DefaultManagement enables the local socket when file YAML omits management.
	DefaultManagement bool
	// SocketPath enables local management at this absolute Unix socket path,
	// overriding the YAML management setting on Linux and macOS.
	SocketPath  string
	Diagnostics io.Writer
	// OpenInterface is required for external mode in standalone YAML.
	// In vpn mode it replaces the native TUN device.
	// Each Read or Write transfers one IP datagram without a link header. Close
	// must unblock concurrent I/O. The service owns the device on success.
	OpenInterface func(context.Context, InterfaceConfig) (io.ReadWriteCloser, error)
	// SocketControl configures physical listeners, ICMP probes, outbound TCP
	// and revocation requests including DNS. It is mutually exclusive with
	// transport.socket_mark and transport.interface. On macOS and Windows it
	// replaces automatic uplink binding and change detection for native TUN.
	SocketControl func(network, address string, conn syscall.RawConn) error
	// UplinkIPv6 supplies a public physical source for wildcard IPv6 bindings.
	// Custom socket policies must provide their own source. A zero address
	// withdraws the previous one. UplinkChanges requests an early resample.
	UplinkIPv6    func() netip.Addr
	UplinkChanges <-chan struct{}
}

// InterfaceConfig describes the verified addresses, enabled VIPs and effective
// routes to install on an external packet interface. IPv4 and IPv6 retain host bits.
type InterfaceConfig struct {
	IPv4, IPv6 netip.Prefix
	AnycastIPs []netip.Addr
	Routes     []netip.Prefix
	MTU        uint32
}

// Service owns one running node and its deployment resources.
type Service struct {
	ctx      context.Context
	cancel   context.CancelCauseFunc
	node     *waysplice.Node
	forwards []localapi.ForwardStatus
	config   *config
	trust    *trustPolicy
	reload   chan struct{}
	done     chan struct{}
	err      error
}

// ErrDeviceCleanup identifies a failure releasing an interface or its host
// settings. It may accompany a cancellation or a transport failure.
var ErrDeviceCleanup = ipdevice.ErrCleanup

var errClosed = errors.New("service closed")

// Check validates credential structure and deployment settings offline without
// writing state, binding sockets or opening a device. It uses the same inputs as Start.
func Check(ctx context.Context, path string, opts Options) error {
	c, err := loadConfig(path, opts)
	if err != nil {
		return err
	}
	node, _, err := c.prepare(ctx, true)
	if err != nil {
		return fmt.Errorf("%s: %w", cmp.Or(c.path, profileConfig), err)
	}
	defer node.Close()
	if c.Interface.Mode == "tun" {
		err = c.tunOptions().Validate(node)
	} else {
		_, err = node.LinkMTU(c.Interface.MTU)
	}
	if err != nil {
		return fmt.Errorf("%s: %w", cmp.Or(c.path, profileConfig), err)
	}
	c.logger.Printf("configuration valid for %s", node.ID())
	return context.Cause(ctx)
}

// Start returns once the service is running. Canceling ctx stops it.
// Options.Profile overrides path. Check Status for the node's current authorization.
func Start(ctx context.Context, path string, opts Options) (*Service, error) {
	c, err := loadConfig(path, opts)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancelCause(ctx)
	s := &Service{ctx: ctx, cancel: cancel, config: c, reload: make(chan struct{}, 1), done: make(chan struct{})}
	ready := make(chan struct{})
	go func() {
		s.err = s.run(ready)
		if s.err != nil {
			s.err = fmt.Errorf("%s: %w", cmp.Or(c.path, profileConfig), s.err)
		}
		cancel(s.err)
		close(s.done)
	}()
	select {
	case <-ready:
		return s, nil
	case <-s.done:
		return nil, s.err
	}
}

// Done returns a channel that closes after cleanup. Call Wait for the result.
func (s *Service) Done() <-chan struct{} { return s.done }

// Wait blocks until cleanup completes and returns the cancellation cause or
// first task failure joined with any device cleanup error. A clean Close returns nil.
func (s *Service) Wait() error {
	<-s.done
	return s.err
}

// Close stops the service and returns the same result as Wait.
// It is safe to call concurrently.
func (s *Service) Close() error {
	s.cancel(errClosed)
	return s.Wait()
}

func (c *config) prepare(ctx context.Context, check bool) (*waysplice.Node, *trustPolicy, error) {
	if err := context.Cause(ctx); err != nil {
		return nil, nil, err
	}
	if !check {
		if c.Interface.Mode == "external" && c.host.OpenInterface == nil {
			return nil, nil, errors.New("external mode requires OpenInterface")
		}
		if err := c.prepareUplink(); err != nil {
			return nil, nil, err
		}
	}
	if c.socketPath != "" {
		if err := localsocket.CheckPath(c.socketPath); err != nil {
			return nil, nil, err
		}
	}
	revoked := new(trustPolicy)
	if _, err := revoked.load(c.settings); err != nil {
		return nil, nil, err
	}
	c.opts.Auth.CheckChain = revoked.check
	node, err := c.newNode(ctx, check)
	if err != nil {
		// A recreated link can be up before its listen addresses have returned.
		if c.Transport.Interface != "" && errors.Is(err, syscall.EADDRNOTAVAIL) {
			return nil, nil, fmt.Errorf("%w: %w", ErrInterfaceUnavailable, err)
		}
		return nil, nil, err
	}
	return node, revoked, nil
}

func (s *Service) openExternal() (*ipdevice.Device, error) {
	node := s.node
	mtu, err := node.LinkMTU(s.config.Interface.MTU)
	if err != nil {
		return nil, err
	}
	addresses, cluster := node.Addresses(), node.Cluster()
	plan := InterfaceConfig{
		IPv4:       netip.PrefixFrom(addresses.IPv4, cluster.Subnet(addresses.IPv4).Bits()),
		IPv6:       netip.PrefixFrom(addresses.IPv6, cluster.Subnet(addresses.IPv6).Bits()),
		AnycastIPs: node.LocalAnycastIPs(),
		Routes:     node.InterfacePrefixes(waysplice.RouteTable{}),
		MTU:        mtu,
	}
	file, err := s.config.host.OpenInterface(s.ctx, plan)
	if err != nil {
		return nil, err
	}
	if file == nil {
		return nil, errors.New("OpenInterface returned a nil device")
	}
	device, err := ipdevice.Attach(node, file, waysplice.IPPortOptions{CountRelayHops: true}, s.cancel)
	if err != nil {
		return nil, errors.Join(err, ipdevice.WrapCleanupError(file.Close()))
	}
	return device, nil
}

func (s *Service) run(ready chan struct{}) (result error) {
	ctx, c := s.ctx, s.config
	opts := c.host
	node, revoked, err := c.prepare(ctx, false)
	if err != nil {
		return err
	}
	var tasks []func() error
	for _, server := range c.servers {
		defer server.Close()
		tasks = append(tasks, func() error { return server.serve(s) })
	}
	defer node.Close()
	logger := c.logger

	s.node, s.trust = node, revoked
	var network *waysplicegvisor.Network
	var device interface {
		io.Closer
		Run(context.Context) error
	}
	switch c.Interface.Mode {
	case "tun":
		tun := c.tunOptions()
		tun.Configure = opts.ConfigureLink
		device, err = waysplicetun.Open(node, tun)
		if err != nil {
			return err
		}
	case "external":
		device, err = s.openExternal()
		if err != nil {
			return err
		}
	case "netstack":
		network, err = waysplicegvisor.NewNetwork(node, waysplicegvisor.Options{MTU: c.Interface.MTU}, waysplice.RouteTable{})
		if err != nil {
			return err
		}
		defer network.Close()
	}
	if device != nil {
		defer func() {
			if err := device.Close(); err != nil {
				result = errors.Join(result, err)
			}
		}()
		tasks = append(tasks, func() error { return device.Run(ctx) })
	}
	var bound []io.Closer
	defer func() {
		for _, resource := range bound {
			resource.Close()
		}
	}()
	for _, b := range c.forwardBindings {
		forward, err := c.Forwarding.open(ctx, b, network)
		if err != nil {
			return fmt.Errorf("bind %s %s: %w", b.Protocol, b.Listen, err)
		}
		tasks = append(tasks, forward.run)
		bound = append(bound, forward.listener)
		s.forwards = append(s.forwards, forward.status)
		logger.Printf("forward %s %s -> %s", b.Protocol, forward.status.Listen, b.Target)
	}
	if path := c.socketPath; path != "" {
		l, err := localsocket.Listen(path)
		if err != nil {
			return fmt.Errorf("management %s: %w", path, err)
		}
		defer l.Close()
		logger.Printf("management socket %s", path)
		tasks = append(tasks, func() error { return s.serveHTTP(l) })
	}
	refreshUplinks := c.initUplinkMonitor(ctx, node)
	if err := node.Start(); err != nil {
		return err
	}
	var wg sync.WaitGroup
	for _, ep := range c.opts.Auth.TrustedEndpoints {
		wg.Go(func() {
			maintainContact(ctx, logger, ep.Network+"://"+ep.Address.String(), ep, node.EndpointDialNeeded, node.ConnectEndpoint)
		})
	}
	for _, raw := range c.opts.Auth.TrustedWebSockets {
		wg.Go(func() { maintainContact(ctx, logger, raw, raw, node.WebSocketDialNeeded, node.ConnectWebSocket) })
	}
	for _, task := range tasks {
		wg.Go(func() {
			if err := task(); err != nil {
				s.cancel(err)
			}
		})
	}
	bound = nil // Each running forward now owns its listener.
	defer func() {
		s.cancel(nil)
		wg.Wait()
	}()
	logger.Printf("ready peer=%s ipv4=%s ipv6=%s mode=%s authorized=%t", node.ID(), node.Addresses().IPv4, node.Addresses().IPv6, c.Interface.Mode, node.ControlStatus().Ready)
	if err := context.Cause(ctx); err != nil {
		return err
	}
	close(ready)
	if err := c.monitorUplink(ctx, refreshUplinks); err != nil {
		s.cancel(err)
	}
	if cause := context.Cause(ctx); cause != errClosed {
		return cause
	}
	return nil
}
