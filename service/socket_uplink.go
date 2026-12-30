//go:build windows || (darwin && !ios)

package service

import (
	"fmt"
	"net"
	"net/netip"

	"gopkg.d7z.net/waysplice/internal/netlisten"
)

// Capture the physical defaults before installing any tunnel routes.
func (c *config) prepareUplink() error {
	if c.host.SocketControl == nil && c.host.UplinkIPv6 == nil {
		c.host.UplinkIPv6 = c.physicalIPv6
	}
	if c.Interface.Mode != "tun" || c.host.SocketControl != nil {
		return nil
	}
	name := c.Interface.Name
	current, err := netlisten.PhysicalUplinks(name)
	if err != nil {
		return err
	}
	if current[0].Index == 0 && current[1].Index == 0 && len(c.Routes.Accept) != 0 {
		return fmt.Errorf("%w: no physical default route", ErrInterfaceUnavailable)
	}
	if err := c.bindUplinks(current); err != nil {
		return err
	}
	c.checkUplink = func() error {
		next, err := netlisten.PhysicalUplinks(name)
		if err != nil || !current[0].SameBinding(next[0]) || !current[1].SameBinding(next[1]) {
			return ErrInterfaceUnavailable
		}
		return nil
	}
	return nil
}

// Let the OS choose a usable source on the physical default without transmitting.
func (c *config) physicalIPv6() netip.Addr {
	routes, err := netlisten.PhysicalUplinks(c.Interface.Name)
	if err != nil || routes[1].Index == 0 {
		return netip.Addr{}
	}
	iface, err := net.InterfaceByIndex(routes[1].Index)
	if err != nil {
		return netip.Addr{}
	}
	conn, err := c.hostDialer().Dial("udp6", "[2000::1]:9")
	if err != nil {
		return netip.Addr{}
	}
	defer conn.Close()
	src := conn.LocalAddr().(*net.UDPAddr).AddrPort().Addr()
	addrs, err := iface.Addrs()
	if err == nil {
		for _, addr := range addrs {
			if local, ok := addr.(*net.IPNet); ok && local.IP.Equal(src.AsSlice()) {
				return src
			}
		}
	}
	return netip.Addr{}
}
