package platform

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/Microsoft/go-winio"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

func TestWindowsProfileVault(t *testing.T) {
	raw := []byte("profile with a local key")
	encrypted, err := protect(raw)
	require.NoError(t, err)
	require.NotEqual(t, raw, encrypted)
	decrypted, err := unprotect(encrypted)
	require.NoError(t, err)
	require.Equal(t, raw, decrypted)
	encrypted[len(encrypted)/2] ^= 1
	_, err = unprotect(encrypted)
	require.Error(t, err)
}

func TestWindowsPipePeer(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	l, cleanup, err := listen()
	require.NoError(t, err)
	defer cleanup()
	defer l.Close()
	stop := context.AfterFunc(ctx, func() { _ = l.Close() })
	defer stop()
	result := make(chan error, 1)
	go func() {
		conn, e := winio.DialPipeContext(ctx, l.Addr().String())
		if e == nil {
			defer conn.Close()
			var pid uint32
			e = windows.GetNamedPipeServerProcessId(windows.Handle(conn.(interface{ Fd() uintptr }).Fd()), &pid)
			if e == nil && int(pid) != os.Getpid() {
				e = windows.ERROR_ACCESS_DENIED
			}
			result <- e
			<-ctx.Done()
			return
		}
		result <- e
	}()
	peer, err := l.Accept()
	require.NoError(t, err)
	defer peer.Close()
	require.NoError(t, <-result)
	require.True(t, verifiedHelper(peer, os.Getpid()))
	require.False(t, verifiedHelper(peer, 0))
}
