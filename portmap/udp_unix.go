//go:build unix

package portmap

import (
	"net"
	"sync"

	"golang.org/x/sys/unix"
)

var replyBuffers = sync.Pool{New: func() any { return new([udpBufferSize]byte) }}

// An idle association should wait in the network poller without retaining
// a maximum-size UDP buffer. Borrow one only for the nonblocking syscall.
func forwardReplies(c net.Conn, send func([]byte) error) {
	udp, ok := c.(*net.UDPConn)
	if !ok {
		copyReplies(c, send)
		return
	}
	raw, err := udp.SyscallConn()
	if err != nil {
		return
	}
	for {
		var buf *[udpBufferSize]byte
		var n int
		var readErr error
		err = raw.Read(func(fd uintptr) bool {
			buf = replyBuffers.Get().(*[udpBufferSize]byte)
			for {
				n, _, readErr = unix.Recvfrom(int(fd), buf[:], 0)
				if readErr != unix.EINTR {
					break
				}
			}
			if readErr == unix.EAGAIN {
				replyBuffers.Put(buf)
				buf = nil
				return false
			}
			return true
		})
		if buf == nil {
			return
		}
		if err == nil && readErr == nil {
			err = send(buf[:n])
		}
		replyBuffers.Put(buf)
		if err != nil || readErr != nil {
			return
		}
	}
}
