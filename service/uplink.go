package service

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"time"

	"gopkg.d7z.net/waysplice"
)

// Subscribe before sampling so a change during startup triggers another read.
func (c *config) initUplinkMonitor(ctx context.Context, node *waysplice.Node) {
	if !slices.ContainsFunc(c.listeners, func(ep waysplice.Endpoint) bool {
		return ep.Network != "ws" && ep.Address.Addr() == netip.IPv6Unspecified()
	}) {
		c.host.UplinkIPv6 = nil
	}
	if (c.host.UplinkIPv6 != nil || c.skippedUDP.IsValid()) && c.host.UplinkChanges == nil {
		c.host.UplinkChanges = watchUplink(ctx)
	}
	if c.host.UplinkIPv6 != nil {
		node.UpdateUplinkIPv6(c.host.UplinkIPv6())
	}
}

// Source changes reuse wildcard sockets. A lost binding or a newly supported
// listener family requires the host to open a fresh set of sockets.
func (c *config) monitorUplink(ctx context.Context, node *waysplice.Node) error {
	var check, poll, refresh <-chan time.Time
	if c.checkUplink != nil {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		check = ticker.C
	}
	var changes <-chan struct{}
	if c.host.UplinkIPv6 != nil || c.skippedUDP.IsValid() {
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
			} else if refresh == nil {
				refresh = time.After(250 * time.Millisecond)
			}
			continue
		case <-poll:
		case <-refresh:
		}
		refresh = nil
		if sample := c.host.UplinkIPv6; sample != nil {
			node.UpdateUplinkIPv6(sample())
		}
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
