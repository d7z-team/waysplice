package netlisten

import (
	"math"
	"net"

	"golang.org/x/sys/unix"
)

// GrowUDPWriteBuffer lets a native UDP socket send a full datagram.
// Darwin limits each send to SO_SNDBUF, which defaults to 9216 bytes.
func GrowUDPWriteBuffer(socket any) {
	udp, ok := socket.(*net.UDPConn)
	if !ok {
		return
	}
	raw, err := udp.SyscallConn()
	if err != nil {
		return
	}
	_ = raw.Control(func(fd uintptr) {
		size, err := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_SNDBUF)
		if err == nil && size < math.MaxUint16 {
			_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_SNDBUF, math.MaxUint16)
		}
	})
}
