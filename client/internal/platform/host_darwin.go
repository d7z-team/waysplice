//go:build !ios

package platform

/*
#include <libproc.h>
*/
import "C"

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"unsafe"

	"gopkg.d7z.net/waysplice/client/internal/i18n"
	"gopkg.d7z.net/waysplice/internal/localsocket"
	"gopkg.d7z.net/waysplice/service"

	"golang.org/x/sys/unix"
)

const (
	macApp      = "/Applications/Waysplice.app"
	macContents = macApp + "/Contents"
	macClient   = macContents + "/MacOS/waysplice-client"
	macHelper   = macContents + "/Helpers/waysplice-vpn"
)

// osascript stays in the foreground until the helper exits. Its PID is not
// the PID of the privileged endpoint, so verify the kernel's executable path.
func matchMacPeer(conn net.Conn, pid int, uid uint32, executable string) bool {
	actual, user, err := localsocket.Credentials(conn.(*net.UnixConn))
	if err != nil || actual <= 0 || user != uid || pid != 0 && pid != actual {
		return false
	}
	var path [C.PROC_PIDPATHINFO_MAXSIZE]byte
	buf := unsafe.Pointer(&path)
	n := C.proc_pidpath(C.int(actual), buf, C.uint(len(path)))
	return n > 0 && unix.ByteSliceToString(path[:]) == executable
}

func elevate(exe, addr string) (func(net.Conn) bool, func(), error) {
	invalidInstall := i18n.Problem{Code: "error.macInstall"}
	if exe != macClient {
		return nil, nil, invalidInstall
	}
	for _, path := range []string{macApp, macContents, macContents + "/MacOS", macContents + "/Helpers", macClient, macHelper} {
		info, err := os.Lstat(path)
		if err != nil || info.Sys().(*syscall.Stat_t).Uid != 0 || info.Mode()&0o022 != 0 {
			return nil, nil, invalidInstall
		}
		valid := info.IsDir()
		if path == macClient || path == macHelper {
			valid = info.Mode().IsRegular() && info.Mode()&0o100 != 0
		}
		if !valid {
			return nil, nil, invalidInstall
		}
	}
	const script = `on run argv
		do shell script ("exec " & quoted form of (item 1 of argv) & " " & quoted form of (item 2 of argv) & " " & quoted form of (item 3 of argv)) with administrator privileges
	end run`
	parent := fmt.Sprintf("%d:%d", os.Getpid(), os.Geteuid())
	cmd := exec.Command("/usr/bin/osascript", "-e", script, macHelper, addr, parent)
	return startHelper(cmd, func(conn net.Conn) bool {
		return matchMacPeer(conn, 0, 0, macHelper)
	})
}

func DialUI(ctx context.Context, addr, parent string) (net.Conn, error) {
	pidText, uidText, _ := strings.Cut(parent, ":")
	return dialControlSocket(ctx, addr, pidText, uidText, func(conn net.Conn, pid int, uid uint32) bool {
		return matchMacPeer(conn, pid, uid, macClient)
	})
}

func ServeVPN(ctx context.Context, conn net.Conn) error {
	return serveControl(ctx, conn, service.Options{}, nil)
}
