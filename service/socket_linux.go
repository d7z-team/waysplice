package service

import (
	"syscall"

	"golang.org/x/sys/unix"
)

func (c *config) socketControl(_, _ string, raw syscall.RawConn) error {
	if c.interfaceIndex != 0 {
		if _, err := c.transportInterface(); err != nil {
			return err
		}
	}
	var optionErr error
	err := raw.Control(func(fd uintptr) {
		// Pin every socket of this service to the same interface incarnation.
		if c.interfaceIndex != 0 {
			optionErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_BINDTOIFINDEX, c.interfaceIndex)
		}
		if optionErr == nil && c.Transport.SocketMark != 0 {
			optionErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, int(c.Transport.SocketMark))
		}
	})
	if err != nil {
		return err
	}
	if optionErr == unix.ENODEV && c.interfaceIndex != 0 {
		return ErrInterfaceUnavailable
	}
	return optionErr
}
