package service

import (
	"net"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestBoundTransport(t *testing.T) {
	c := &config{settings: &settings{}}
	c.Transport.Interface = "lo"
	require.NoError(t, c.prepareTransport())
	link, err := c.transportInterface()
	require.NoError(t, err)
	c.interfaceIndex = link.Index
	d := c.hostDialer()
	require.NotNil(t, d.Resolver.Dial)
	l := net.ListenConfig{Control: d.Control}
	conn, err := l.ListenPacket(t.Context(), "udp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer conn.Close()
	raw, err := conn.(*net.UDPConn).SyscallConn()
	require.NoError(t, err)
	var got int
	var socketErr error
	require.NoError(t, raw.Control(func(fd uintptr) { got, socketErr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_BINDTOIFINDEX) }))
	require.NoError(t, socketErr)
	require.Equal(t, link.Index, got)
	c.interfaceIndex++
	_, err = d.DialContext(t.Context(), "tcp4", "127.0.0.1:4242")
	require.ErrorIs(t, err, ErrInterfaceUnavailable)
	_, err = d.Resolver.Dial(t.Context(), "udp4", "127.0.0.1:53")
	require.ErrorIs(t, err, ErrInterfaceUnavailable)
	c.host.SocketControl = func(string, string, syscall.RawConn) error { return nil }
	require.ErrorContains(t, c.prepareTransport(), "SocketControl")
}
