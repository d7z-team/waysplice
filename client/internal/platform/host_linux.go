//go:build !android

package platform

import (
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"

	"gopkg.d7z.net/waysplice/client/internal/i18n"
	"gopkg.d7z.net/waysplice/service"

	"github.com/jeandeaual/go-locale"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

var protect, unprotect func([]byte) ([]byte, error)

func listen() (net.Listener, func(), error) {
	dir, err := os.MkdirTemp("/tmp", "waysplice-")
	if err != nil {
		return nil, nil, err
	}
	cleanup := func() { _ = os.RemoveAll(dir) }
	l, err := net.Listen("unix", filepath.Join(dir, "control"))
	if err != nil {
		cleanup()
		return nil, nil, err
	}
	return l, cleanup, nil
}

func elevate(ctx context.Context, dir, addr string) (int, func(), error) {
	// Closing the control channel must allow the helper to remove policy rules.
	cmd := exec.Command("pkexec", filepath.Join(dir, "waysplice-vpn"), addr, strconv.Itoa(os.Getpid()))
	if err := ctx.Err(); err != nil {
		return 0, nil, err
	}
	if err := cmd.Start(); err != nil {
		return 0, nil, err
	}
	return cmd.Process.Pid, func() { _ = cmd.Wait() }, nil
}

func matchUnixPeer(conn net.Conn, pid int, uid uint32) bool {
	raw, err := conn.(*net.UnixConn).SyscallConn()
	if err != nil {
		return false
	}
	var cred *unix.Ucred
	err = raw.Control(func(fd uintptr) { cred, _ = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) })
	return err == nil && cred != nil && int(cred.Pid) == pid && cred.Uid == uid
}

func verifiedHelper(conn net.Conn, pid int) bool { return matchUnixPeer(conn, pid, 0) }

func DialUI(ctx context.Context, addr, parent string) (net.Conn, error) {
	pid, err := strconv.Atoi(parent)
	if err != nil {
		return nil, err
	}
	uid, err := strconv.ParseUint(os.Getenv("PKEXEC_UID"), 10, 32)
	if err != nil || os.Geteuid() != 0 || !filepath.IsAbs(addr) {
		return nil, errors.New("expected Polkit authorization")
	}
	c, err := (&net.Dialer{}).DialContext(ctx, "unix", addr)
	if err != nil {
		return nil, err
	}
	if !matchUnixPeer(c, pid, uint32(uid)) {
		_ = c.Close()
		return nil, errors.New("unexpected control process")
	}
	return c, nil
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

func ReadLanguages() (i18n.Preferences, error) {
	tags, err := locale.GetLocales()
	return i18n.Preferences{System: tags}, err
}
