//go:build !android

package service

import (
	"fmt"
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

func (c *config) prepareUplink() error {
	if c.host.SocketControl == nil && c.host.UplinkIPv6 == nil {
		c.host.UplinkIPv6 = c.physicalIPv6
	}
	name, mark := c.Transport.Interface, c.Transport.SocketMark
	if name == "" && mark == 0 {
		return nil
	}
	var index int
	if name != "" {
		c.checkUplink = func() error {
			link, err := net.InterfaceByName(name)
			if err != nil || link.Flags&net.FlagUp == 0 || index != 0 && link.Index != index {
				return fmt.Errorf("%w: %s", ErrInterfaceUnavailable, name)
			}
			if index == 0 {
				index = link.Index
			}
			return nil
		}
		if err := c.checkUplink(); err != nil {
			return err
		}
	}
	c.host.SocketControl = func(_, _ string, raw syscall.RawConn) error {
		if c.checkUplink != nil {
			if err := c.checkUplink(); err != nil {
				return err
			}
		}
		var optionErr error
		err := raw.Control(func(fd uintptr) {
			if index != 0 {
				optionErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_BINDTOIFINDEX, index)
			}
			if optionErr == nil && mark != 0 {
				optionErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, int(mark))
			}
		})
		if err != nil {
			return err
		}
		if optionErr == unix.ENODEV && index != 0 {
			return ErrInterfaceUnavailable
		}
		return optionErr
	}
	return nil
}
