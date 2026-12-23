//go:build !ios

package netlisten

import (
	"net"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

func TestDefaultUplinks(t *testing.T) {
	links := []net.Interface{
		{Index: 2, Name: "en0", Flags: net.FlagUp},
		{Index: 3, Name: "en1", Flags: net.FlagUp},
		{Index: 4, Name: "utun0", Flags: net.FlagUp},
	}
	gw := &route.Inet4Addr{IP: [4]byte{192, 0, 2, 1}}
	v4 := []route.Addr{&route.Inet4Addr{}, gw, &route.Inet4Addr{}, unix.RTAX_IFA: &route.Inet4Addr{IP: [4]byte{192, 0, 2, 2}}}
	v6 := []route.Addr{&route.Inet6Addr{}, &route.Inet6Addr{IP: netip.MustParseAddr("fe80::1").As16()}, &route.Inet6Addr{}, unix.RTAX_IFA: nil}
	messages := []route.Message{
		&route.RouteMessage{Index: 4, Flags: unix.RTF_UP, Addrs: v4},
		&route.RouteMessage{Index: 3, Flags: unix.RTF_UP, Addrs: []route.Addr{&route.Inet4Addr{}, gw, &route.Inet4Addr{IP: [4]byte{128}}}},
		&route.RouteMessage{Index: 3, Flags: unix.RTF_UP | unix.RTF_IFSCOPE, Addrs: v4},
		&route.RouteMessage{Index: 2, Flags: unix.RTF_UP, Addrs: v4},
		&route.RouteMessage{Index: 3, Flags: unix.RTF_UP, Addrs: v6},
	}
	best := defaultUplinks(messages, links)
	require.Equal(t, "en0", best[0].Name)
	require.Equal(t, netip.MustParseAddr("192.0.2.2"), best[0].Source)
	require.Equal(t, "en1", best[1].Name)
	require.Equal(t, netip.MustParseAddr("fe80::1"), best[1].Gateway)
	links[0].Flags = 0
	require.Equal(t, "en1", defaultUplinks(messages, links)[0].Name)
	links[1].Flags = 0
	require.Empty(t, defaultUplinks(messages, links))
}
