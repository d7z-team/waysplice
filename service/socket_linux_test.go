//go:build !android

package service

import (
	"net"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func TestBoundTransport(t *testing.T) {
	c := &config{settings: &settings{}}
	c.Transport.Interface = "lo"
	require.NoError(t, c.prepareTransport(nil))
	link, err := net.InterfaceByName("lo")
	require.NoError(t, err)
	require.NoError(t, c.prepareUplink())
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
	c.checkUplink = func() error { return ErrInterfaceUnavailable }
	_, err = d.DialContext(t.Context(), "tcp4", "127.0.0.1:4242")
	require.ErrorIs(t, err, ErrInterfaceUnavailable)
	_, err = d.Resolver.Dial(t.Context(), "udp4", "127.0.0.1:53")
	require.ErrorIs(t, err, ErrInterfaceUnavailable)
	require.ErrorContains(t, c.prepareTransport(nil), "SocketControl")
}

func TestPhysicalSourceOnPPP(t *testing.T) {
	stable := net.ParseIP("2001:db8:1::1")
	temporary := net.ParseIP("2001:db8:1::2")
	addrs := []netlink.Addr{
		{LinkIndex: 4, IPNet: &net.IPNet{IP: temporary, Mask: net.CIDRMask(64, 128)}, Flags: unix.IFA_F_TEMPORARY},
		{LinkIndex: 5, IPNet: &net.IPNet{IP: net.ParseIP("2001:db8:1::3"), Mask: net.CIDRMask(64, 128)}},
		{LinkIndex: 4, IPNet: &net.IPNet{IP: net.ParseIP("2001:db8:2::1"), Mask: net.CIDRMask(32, 128)}},
		{LinkIndex: 4, IPNet: &net.IPNet{IP: stable, Mask: net.CIDRMask(128, 128)}},
	}
	ip, index := preferredIPv6Source(temporary, addrs)
	require.Equal(t, 4, index)
	require.Equal(t, stable.String(), ip.String())
	for _, flag := range []int{unix.IFA_F_TENTATIVE, unix.IFA_F_DADFAILED, unix.IFA_F_DEPRECATED} {
		addrs[3].Flags = flag
		ip, _ = preferredIPv6Source(temporary, addrs)
		require.Equal(t, temporary.String(), ip.String())
	}
	addrs[0].Flags = unix.IFA_F_TENTATIVE
	ip, _ = preferredIPv6Source(temporary, addrs)
	require.False(t, ip.IsValid())
	ip, _ = preferredIPv6Source(net.ParseIP("2001:db8:1::"), addrs)
	require.False(t, ip.IsValid())
}
