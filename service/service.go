// Package service runs a mesh node from standalone YAML, a deployment archive or an in-memory profile.
package service

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"
	"time"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/internal/ipdevice"
	"gopkg.d7z.net/waysplice/service/internal/localsocket"
	"gopkg.d7z.net/waysplice/service/localapi"
	"gopkg.d7z.net/waysplice/waysplicegvisor"
	"gopkg.d7z.net/waysplice/waysplicetun"
)

// Options connects a deployment to its host. The zero value uses the system network.
type Options struct {
	// Profile supplies an immutable, self-contained deployment at start and reload.
	// In this mode path is unused and no paths from the deployment are opened.
	Profile func() *Profile
	// KeyPassword is called when Check, Start or Reload loads an encrypted node key.
	KeyPassword func() (string, error)
	// DialTCP overrides physical TCP dialing, including hostname resolution
	// for revocation requests. The dialer carries the host socket policy.
	DialTCP func(context.Context, *net.Dialer, string, string) (net.Conn, error)
	// ConfigureLink applies host settings to a native TUN device.
	ConfigureLink waysplicetun.ConfigureLink
	SocketPath    string
	Diagnostics   io.Writer
	// OpenInterface is required for external mode in standalone YAML.
	// For an archived or in-memory VPN profile it replaces the native TUN device.
	// Each Read or Write transfers one IP datagram without a link header. Close
	// must unblock concurrent I/O. The service owns the device on success.
	OpenInterface func(context.Context, InterfaceConfig) (io.ReadWriteCloser, error)
	// SocketControl runs before binding physical listeners or dialing physical TCP,
	// CRL and OCSP endpoints, and their DNS servers. It is mutually exclusive with
	// transport.socket_mark and transport.interface.
	SocketControl func(network, address string, conn syscall.RawConn) error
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
		return fmt.Errorf("%s: %w", c.path, err)
	}
	defer node.Close()
	if c.Interface.Mode == "tun" {
		err = c.tunOptions().Validate(node)
	} else {
		_, err = node.LinkMTU(c.Interface.MTU)
	}
	if err != nil {
		return fmt.Errorf("%s: %w", c.path, err)
	}
	c.logger.Printf("configuration valid for %s", node.ID())
	return context.Cause(ctx)
}

// Start reads a complete archive for .waysplice and .zip paths or standalone YAML
// for other paths. Options.Profile overrides path. Start returns once resources are
// running. Check Snapshot.Node.Ready via Status for current authorization.
// Canceling ctx stops the service.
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
			s.err = fmt.Errorf("%s: %w", c.path, s.err)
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

// Wait blocks until all owned resources have been released. It reports parent
// cancellation or the first background failure. Explicit Close returns nil.
func (s *Service) Wait() error {
	<-s.done
	if errors.Is(s.err, errClosed) {
		return nil
	}
	return s.err
}

// Close stops the service and waits for shutdown. It is safe to call concurrently.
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
	opts := c.host
	management := c.Management || opts.SocketPath != ""
	if management && runtime.GOOS != "linux" {
		return nil, nil, errors.New("local management requires Linux")
	}
	if opts.SocketPath != "" && !filepath.IsAbs(opts.SocketPath) {
		return nil, nil, errors.New("management socket requires an absolute path")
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

func (s *Service) run(ready chan struct{}) error {
	ctx, c := s.ctx, s.config
	opts := c.host
	node, revoked, err := c.prepare(ctx, false)
	if err != nil {
		return err
	}
	defer node.Close()
	logger := c.logger

	s.node, s.trust = node, revoked
	var tasks []func() error
	var network *waysplicegvisor.Network
	switch c.Interface.Mode {
	case "tun":
		tun := c.tunOptions()
		tun.Configure = opts.ConfigureLink
		device, err := waysplicetun.Open(node, tun)
		if err != nil {
			return err
		}
		defer device.Close()
		tasks = append(tasks, func() error { return device.Run(ctx) })
	case "external":
		mtu, err := node.LinkMTU(c.Interface.MTU)
		if err != nil {
			return err
		}
		addresses, cluster := node.Addresses(), node.Cluster()
		plan := InterfaceConfig{
			IPv4:       netip.PrefixFrom(addresses.IPv4, cluster.Subnet(addresses.IPv4).Bits()),
			IPv6:       netip.PrefixFrom(addresses.IPv6, cluster.Subnet(addresses.IPv6).Bits()),
			AnycastIPs: node.LocalAnycastIPs(),
			Routes:     node.InterfacePrefixes(waysplice.RouteTable{}),
			MTU:        mtu,
		}
		file, err := opts.OpenInterface(ctx, plan)
		if err != nil {
			return err
		}
		if file == nil {
			return errors.New("OpenInterface returned a nil device")
		}
		device, err := ipdevice.Attach(node, file, waysplice.IPPortOptions{CountRelayHops: true}, s.cancel)
		if err != nil {
			file.Close()
			return err
		}
		defer device.Close()
		tasks = append(tasks, func() error { return device.Run(ctx) })
	case "netstack":
		network, err = waysplicegvisor.NewNetwork(node, waysplicegvisor.Options{MTU: c.Interface.MTU}, waysplice.RouteTable{})
		if err != nil {
			return err
		}
		defer network.Close()
	}
	var bound []io.Closer
	defer func() {
		for _, resource := range bound {
			resource.Close()
		}
	}()
	for _, b := range c.bindings {
		forward, err := openForward(ctx, b, network)
		if err != nil {
			return fmt.Errorf("bind %s %s: %w", b.Protocol, b.Listen, err)
		}
		tasks = append(tasks, forward.run)
		bound = append(bound, forward.listener)
		s.forwards = append(s.forwards, forward.status)
		logger.Printf("forward %s %s -> %s", b.Protocol, forward.status.Listen, b.Target)
	}
	if c.Management || opts.SocketPath != "" {
		path := opts.SocketPath
		if path == "" {
			path = localapi.DefaultSocket()
		}
		l, err := localsocket.Listen(path)
		if err != nil {
			return fmt.Errorf("management %s: %w", path, err)
		}
		defer l.Close()
		logger.Printf("management socket %s", path)
		tasks = append(tasks, func() error { return s.serveHTTP(l) })
	}
	if err := node.Start(); err != nil {
		return err
	}
	var wg sync.WaitGroup
	for _, ep := range c.opts.Auth.TrustedEndpoints {
		wg.Go(func() { maintainContact(ctx, node, ep, logger) })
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
	var poll <-chan time.Time
	if c.checkUplink != nil {
		timer := time.NewTicker(time.Second)
		defer timer.Stop()
		poll = timer.C
	}
	for {
		select {
		case <-ctx.Done():
			return context.Cause(ctx)
		case <-poll:
			if err := c.checkUplink(); err != nil {
				s.cancel(err)
				return context.Cause(ctx)
			}
		}
	}
}
