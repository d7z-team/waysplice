package service

import (
	"errors"
	"fmt"
	"math/bits"
	"syscall"

	"gopkg.d7z.net/waysplice/internal/netlisten"

	"golang.org/x/sys/windows"
)

func (c *config) bindUplinks(current [2]netlisten.Uplink) error {
	for _, route := range c.Routes.Accept {
		p := route.Prefix
		if p.Bits() != 0 {
			continue
		}
		i := 0
		if p.Addr().Is6() {
			i = 1
		}
		if current[i].Index != 0 && current[i].Metric <= 1 {
			return fmt.Errorf("ambiguous default route for %s", p)
		}
	}
	c.host.SocketControl = func(network, _ string, conn syscall.RawConn) error {
		// IP_UNICAST_IF uses network order for IPv4 and host order for IPv6.
		const unicastIF = 31
		level, index := windows.IPPROTO_IP, int(bits.ReverseBytes32(uint32(current[0].Index)))
		if network == "udp6" || network == "tcp6" {
			level, index = windows.IPPROTO_IPV6, current[1].Index
		}
		if index == 0 {
			if len(c.Routes.Accept) != 0 {
				return syscall.EAFNOSUPPORT
			}
			return nil
		}
		var setErr error
		err := conn.Control(func(fd uintptr) { setErr = windows.SetsockoptInt(windows.Handle(fd), level, unicastIF, index) })
		return errors.Join(err, setErr)
	}
	return nil
}
