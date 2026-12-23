//go:build (linux && !android) || (darwin && !ios)

package localsocket

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestStatusListenerRestarts(t *testing.T) {
	t.Setenv("GOTMPDIR", "/tmp")
	dir := filepath.Join(t.TempDir(), "run")
	path := filepath.Join(dir, strings.Repeat("x", len(unix.RawSockaddrUnix{}.Path)-len(dir)-2))
	_, err := Listen(path + "x")
	require.ErrorContains(t, err, "path exceeds")
	require.NoDirExists(t, dir)
	l, err := Listen(path)
	require.NoError(t, err)
	socketInfo, err := os.Stat(path)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), socketInfo.Mode().Perm())
	_, err = Listen(path)
	require.Error(t, err)
	conn, err := net.Dial("unix", path)
	require.NoError(t, err)
	conn.Close()
	require.NoError(t, l.Close())
	require.NoFileExists(t, path)
	// Leave a socket inode behind as after an interrupted process.
	old, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	require.NoError(t, err)
	_, err = Listen(path)
	require.ErrorContains(t, err, "already in use")
	old.SetUnlinkOnClose(false)
	require.NoError(t, old.Close())
	l, err = Listen(path)
	require.NoError(t, err)
	defer l.Close()
	info, err := os.Stat(dir)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o700), info.Mode().Perm())
}
