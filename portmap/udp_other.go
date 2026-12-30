//go:build !unix

package portmap

import "net"

func forwardReplies(c net.Conn, send func([]byte) error) { copyReplies(c, send) }
