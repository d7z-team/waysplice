//go:build !ios

package service

import (
	"net"
	"testing"

	"gopkg.d7z.net/waysplice/internal/netlisten"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestBoundTransport(t *testing.T) {
	loopback, err := net.InterfaceByName("lo0")
	require.NoError(t, err)
	c := &config{settings: &settings{}}
	link := netlisten.Uplink{Index: loopback.Index}
	require.NoError(t, c.bindUplinks([2]netlisten.Uplink{link, link}))
	d := c.hostDialer()
	require.NotNil(t, d.Resolver.Dial)
	l := net.ListenConfig{Control: d.Control}
	for i, network := range []string{"udp4", "udp6"} {
		level, option := unix.IPPROTO_IP, unix.IP_BOUND_IF
		if i == 1 {
			level, option = unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF
		}
		pc, err := l.ListenPacket(t.Context(), network, ":0")
		require.NoError(t, err)
		defer pc.Close()
		raw, err := pc.(*net.UDPConn).SyscallConn()
		require.NoError(t, err)
		var got int
		var sockErr error
		require.NoError(t, raw.Control(func(fd uintptr) { got, sockErr = unix.GetsockoptInt(int(fd), level, option) }))
		require.NoError(t, sockErr)
		require.Equal(t, loopback.Index, got)
	}
}
