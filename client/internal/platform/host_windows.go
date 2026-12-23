package platform

import (
	"context"
	"crypto/rand"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unsafe"

	"gopkg.d7z.net/waysplice/client/internal/i18n"
	"gopkg.d7z.net/waysplice/service"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

const pipePrefix = "\\\\.\\pipe\\waysplice-"

func listen() (net.Listener, func(), error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, nil, err
	}
	acl := "D:P(A;;GA;;;BA)(A;;GA;;;" + user.User.Sid.String() + ")"
	l, err := winio.ListenPipe(pipePrefix+rand.Text(), &winio.PipeConfig{SecurityDescriptor: acl})
	return l, func() {}, err
}

func elevate(exe, addr string) (func(net.Conn) bool, func(), error) {
	// SEE_MASK_NOCLOSEPROCESS keeps the elevated process handle for authentication.
	type shellExecuteInfo struct {
		size, mask                        uint32
		hwnd                              uintptr
		verb, file, parameters, directory *uint16
		show                              int32
		instance, idList, class, key      uintptr
		hotKey                            uint32
		icon                              uintptr
		process                           windows.Handle
	}
	info := shellExecuteInfo{
		mask: 0x40 | 0x100, verb: windows.StringToUTF16Ptr("runas"),
		file:       windows.StringToUTF16Ptr(filepath.Join(filepath.Dir(exe), "waysplice-vpn.exe")),
		parameters: windows.StringToUTF16Ptr(addr + " " + strconv.Itoa(os.Getpid())),
	}
	info.size = uint32(unsafe.Sizeof(info))
	ok, _, err := windows.NewLazySystemDLL("shell32.dll").NewProc("ShellExecuteExW").Call(uintptr(unsafe.Pointer(&info)))
	if ok == 0 {
		return nil, nil, err
	}
	pid, err := windows.GetProcessId(info.process)
	if err != nil {
		_ = windows.CloseHandle(info.process)
		return nil, nil, err
	}
	return func(c net.Conn) bool { return verifiedHelper(c, int(pid)) }, func() {
		_, _ = windows.WaitForSingleObject(info.process, windows.INFINITE)
		_ = windows.CloseHandle(info.process)
	}, nil
}

func verifiedHelper(conn net.Conn, pid int) bool {
	var id uint32
	return windows.GetNamedPipeClientProcessId(windows.Handle(conn.(interface{ Fd() uintptr }).Fd()), &id) == nil && int(id) == pid
}

func DialUI(ctx context.Context, addr, parent string) (net.Conn, error) {
	if !strings.HasPrefix(addr, pipePrefix) || !windows.GetCurrentProcessToken().IsElevated() {
		return nil, errors.New("expected elevated local pipe")
	}
	c, err := winio.DialPipeContext(ctx, addr)
	if err != nil {
		return nil, err
	}
	var id uint32
	if windows.GetNamedPipeServerProcessId(windows.Handle(c.(interface{ Fd() uintptr }).Fd()), &id) != nil || strconv.Itoa(int(id)) != parent {
		_ = c.Close()
		return nil, errors.New("unexpected control process")
	}
	return c, nil
}

// ServeVPN hosts only native interfaces in the privileged helper.
func ServeVPN(ctx context.Context, conn net.Conn) error {
	return serveControl(ctx, conn, service.Options{}, nil)
}

func ReadLanguages() (i18n.Preferences, error) {
	tags, err := windows.GetUserPreferredUILanguages(windows.MUI_LANGUAGE_NAME)
	return i18n.Preferences{System: tags}, err
}
