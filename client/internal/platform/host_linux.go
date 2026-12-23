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
	"gopkg.d7z.net/waysplice/service"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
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

// ServeVPN refreshes physical resolvers when the main default route changes.
// The VPN uses a separate table, so its own setup cannot trigger a restart.
func ServeVPN(parent context.Context, conn net.Conn) error {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	changes := make(chan struct{}, 1)
	updates := make(chan netlink.RouteUpdate)
	if err := netlink.RouteSubscribe(updates, ctx.Done()); err != nil {
		_ = conn.Close()
		return err
	}
	go func() {
		defer close(changes)
		for update := range updates {
			if !mainDefault(update.Route) {
				continue
			}
			select {
			case changes <- struct{}{}:
			default:
			}
		}
	}()
	return serveControl(ctx, conn, service.Options{}, changes)
}

func mainDefault(r netlink.Route) bool {
	if r.Table != unix.RT_TABLE_MAIN {
		return false
	}
	if r.Dst == nil {
		return true
	}
	bits, _ := r.Dst.Mask.Size()
	return bits == 0
}
