//go:build !ios

package service

import (
	"errors"
	"net/netip"
	"syscall"

	"gopkg.d7z.net/waysplice/internal/netlisten"

	"golang.org/x/sys/unix"
)

func (c *config) bindUplinks(current [2]netlisten.Uplink) error {
	var imported [2]bool
	for _, r := range c.Routes.Accept {
		if r.Prefix.Addr().Is4() {
			imported[0] = true
		} else {
			imported[1] = true
		}
	}
	c.host.SocketControl = func(network, address string, raw syscall.RawConn) error {
		if ap, err := netip.ParseAddrPort(address); err == nil && ap.Addr().IsLoopback() {
			return nil
		}
		family, level, option := 0, unix.IPPROTO_IP, unix.IP_BOUND_IF
		if network == "tcp6" || network == "udp6" || network == "ip6" {
			family, level, option = 1, unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF
		}
		index := current[family].Index
		if index == 0 {
			if imported[family] {
				return syscall.EAFNOSUPPORT
			}
			return nil
		}
		var bindErr error
		err := raw.Control(func(fd uintptr) {
			bindErr = unix.SetsockoptInt(int(fd), level, option, index)
		})
		if bindErr == unix.ENXIO || bindErr == unix.ENODEV {
			return ErrInterfaceUnavailable
		}
		return errors.Join(err, bindErr)
	}
	return nil
}
