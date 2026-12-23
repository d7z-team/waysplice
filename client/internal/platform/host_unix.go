//go:build (linux && !android) || (darwin && !ios)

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

	"github.com/jeandeaual/go-locale"
)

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

// Let the helper clean up routes and DNS on control socket closure, even
// when the UI context is already canceled.
func startHelper(cmd *exec.Cmd, verify func(net.Conn) bool) (func(net.Conn) bool, func(), error) {
	if err := cmd.Start(); err != nil {
		return nil, nil, err
	}
	return verify, func() { _ = cmd.Wait() }, nil
}

func dialControlSocket(ctx context.Context, addr, pidText, uidText string, verify func(net.Conn, int, uint32) bool) (net.Conn, error) {
	pid, pidErr := strconv.Atoi(pidText)
	uid, uidErr := strconv.ParseUint(uidText, 10, 32)
	if pidErr != nil || pid <= 0 || uidErr != nil || os.Geteuid() != 0 || !filepath.IsAbs(addr) {
		return nil, errors.New("expected an authorized VPN session")
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", addr)
	if err != nil {
		return nil, err
	}
	if !verify(conn, pid, uint32(uid)) {
		_ = conn.Close()
		return nil, errors.New("unexpected control process")
	}
	return conn, nil
}

func ReadLanguages() (i18n.Preferences, error) {
	tags, err := locale.GetLocales()
	return i18n.Preferences{System: tags}, err
}
