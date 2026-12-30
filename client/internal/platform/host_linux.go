//go:build !android

package platform

import (
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"

	"gopkg.d7z.net/waysplice/internal/localsocket"
)

func elevate(exe, addr string) (func(net.Conn) bool, func(), error) {
	cmd := exec.Command("pkexec", filepath.Join(filepath.Dir(exe), "waysplice-vpn"), addr, strconv.Itoa(os.Getpid()))
	return startHelper(cmd, func(conn net.Conn) bool {
		return matchUnixPeer(conn, cmd.Process.Pid, 0)
	})
}

func matchUnixPeer(conn net.Conn, pid int, uid uint32) bool {
	peer, user, err := localsocket.Credentials(conn.(*net.UnixConn))
	return err == nil && peer == pid && user == uid
}

func DialUI(ctx context.Context, addr, parent string) (net.Conn, error) {
	return dialControlSocket(ctx, addr, parent, os.Getenv("PKEXEC_UID"), matchUnixPeer)
}
