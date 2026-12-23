//go:build (linux && !android) || (darwin && !ios)

// Package localsocket manages private Unix sockets and authenticates local peers.
package localsocket

import "net"

// Credentials returns the peer process ID and effective user ID.
func Credentials(conn *net.UnixConn) (int, uint32, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, 0, err
	}
	var pid int
	var uid uint32
	var socketErr error
	if err := raw.Control(func(fd uintptr) {
		pid, uid, socketErr = credentials(int(fd))
	}); err != nil {
		return 0, 0, err
	}
	return pid, uid, socketErr
}
