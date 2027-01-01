package service

import (
	"context"
	"net"
	"net/netip"
	"time"

	"gopkg.d7z.net/waysplice"
)

type uplinkRoute struct {
	index, mtu                  int
	source, gateway, advertised netip.Addr
}

// Subscribe before sampling so a change during startup triggers another read.
func (c *config) initUplinkMonitor(ctx context.Context, node *waysplice.Node) func() {
	routes := make(map[bool]uplinkRoute, 2)
	var wildcard6 bool
	for _, ep := range c.listeners {
		addr := ep.Address.Addr()
		if ep.Network != "ws" && addr == netip.IPv6Unspecified() {
			wildcard6 = true
		}
		if c.sampleUplink != nil && ep.Network == "udp" {
			routes[addr.Is6()] = uplinkRoute{}
		}
	}
	source := c.host.UplinkIPv6
	if !wildcard6 {
		source = nil
	} else if source == nil && c.sampleUplink != nil {
		routes[true] = uplinkRoute{}
	}
	if len(routes) == 0 && source == nil && !c.skippedUDP.IsValid() {
		return nil
	}
	if c.host.UplinkChanges == nil {
		c.host.UplinkChanges = watchUplink(ctx)
	}
	refresh := func() {
		if source != nil {
			node.UpdateUplinkIPv6(source())
		}
		for ipv6, prev := range routes {
			current := c.sampleUplink(ipv6)
			routes[ipv6] = current
			if ipv6 && wildcard6 && source == nil {
				node.UpdateUplinkIPv6(current.advertised)
			}
			if current.index != 0 && current != prev {
				node.RecheckUDPPaths(ipv6)
			}
		}
	}
	refresh()
	return refresh
}

// Source changes reuse wildcard sockets. A lost binding or a newly supported
// listener family requires the host to open a fresh set of sockets.
func (c *config) monitorUplink(ctx context.Context, refresh func()) error {
	var check, poll, debounce <-chan time.Time
	if c.checkUplink != nil {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		check = ticker.C
	}
	var changes <-chan struct{}
	if refresh != nil {
		changes = c.host.UplinkChanges
		ticker := time.NewTicker(15 * time.Second)
		defer ticker.Stop()
		poll = ticker.C
	}
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-check:
			if err := c.checkUplink(); err != nil {
				return err
			}
			continue
		case _, ok := <-changes:
			if !ok {
				changes = nil
			} else if debounce == nil {
				debounce = time.After(250 * time.Millisecond)
			}
			continue
		case <-poll:
		case <-debounce:
		}
		debounce = nil
		refresh()
		if addr := c.skippedUDP; addr.IsValid() {
			lc := net.ListenConfig{Control: c.host.SocketControl}
			conn, err := lc.ListenPacket(ctx, socketNetwork("udp", addr.Addr()), addr.String())
			if err == nil {
				conn.Close()
				return ErrInterfaceUnavailable
			}
		}
	}
}
