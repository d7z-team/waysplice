//go:build !ios

package waysplicetun

import (
	"encoding/binary"
	"io"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestUTUNRoutes(t *testing.T) {
	v4 := netip.MustParsePrefix("0.0.0.0/0")
	v6 := netip.MustParsePrefix("::/0")
	local := netip.MustParsePrefix("fd13::/64")
	host := netip.MustParsePrefix("10.13.0.2/32")
	half := netip.MustParsePrefix("128.0.0.0/1")
	require.Equal(t, []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/1"), half,
		local, netip.MustParsePrefix("::/1"), netip.MustParsePrefix("8000::/1"),
	}, utunRoutes([]netip.Prefix{v4, half, local, host, v6}, []netip.Addr{host.Addr()}))
}

func TestUTUNPacketsAndClose(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	require.NoError(t, err)
	defer func() { _ = unix.Close(fds[1]) }()
	require.NoError(t, unix.SetNonblock(fds[0], true))
	f := os.NewFile(uintptr(fds[0]), "utun")
	defer func() { _ = f.Close() }()
	raw, err := f.SyscallConn()
	require.NoError(t, err)
	d := utun{File: f, raw: raw}
	for _, family := range []uint32{unix.AF_INET, unix.AF_INET6} {
		packet := []byte{0x45, 1, 2, 3}
		if family == unix.AF_INET6 {
			packet[0] = 0x60
		}
		n, err := d.Write(packet)
		require.NoError(t, err)
		require.Equal(t, len(packet), n)
		wire := make([]byte, 32)
		n, err = unix.Read(fds[1], wire)
		require.NoError(t, err)
		require.Equal(t, family, binary.BigEndian.Uint32(wire))
		require.Equal(t, packet, wire[4:n])
		_, err = unix.Write(fds[1], wire[:n])
		require.NoError(t, err)
		_, err = d.Read(make([]byte, len(packet)-1))
		require.ErrorIs(t, err, io.ErrShortBuffer)
		_, err = unix.Write(fds[1], wire[:n])
		require.NoError(t, err)
		buf := make([]byte, len(packet))
		n, err = d.Read(buf)
		require.NoError(t, err)
		require.Equal(t, packet, buf[:n])
	}
	closed := make(chan error, 1)
	go func() { _, err := d.Read(make([]byte, 32)); closed <- err }()
	require.NoError(t, d.Close())
	select {
	case err := <-closed:
		require.Error(t, err)
	case <-time.After(2 * time.Second):
		t.Fatal("utun read did not return after close")
	}
}
