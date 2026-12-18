package service

import (
	"net/netip"
	"slices"
	"strconv"
	"testing"

	"gopkg.d7z.net/waysplice/pki"

	"github.com/stretchr/testify/require"
)

func TestForwardBindings(t *testing.T) {
	var c settings
	c.Interface.Mode = "netstack"
	c.AnycastIPs = []netip.Addr{netip.MustParseAddr("10.13.0.200")}
	c.Forwards = []forwardRule{
		{"mesh_to_host", "tcp", ":8080", "127.0.0.1:18080"},
		{"host_to_mesh", "tcp", "0.0.0.0:8080", "[fd13::2]:80"},
		{"mesh_to_host", "udp", "10.13.0.200:0", "[::1]:53"},
		{"host_to_mesh", "udp", "[::1]:0", "10.13.0.2:53"},
		{"host_to_mesh", "tcp", "10.13.0.1:8081", "[fd13::2]:80"},
	}
	local := pki.Addresses{IPv4: netip.MustParseAddr("10.13.0.1"), IPv6: netip.MustParseAddr("fd13::1")}
	bindings, err := c.forwardBindings(local)
	require.NoError(t, err)
	require.Equal(t, []forwardBinding{
		{true, "tcp", netip.MustParseAddrPort("10.13.0.1:8080"), netip.MustParseAddrPort("127.0.0.1:18080")},
		{true, "tcp", netip.MustParseAddrPort("[fd13::1]:8080"), netip.MustParseAddrPort("127.0.0.1:18080")},
		{false, "tcp", netip.MustParseAddrPort("0.0.0.0:8080"), netip.MustParseAddrPort("[fd13::2]:80")},
		{true, "udp", netip.MustParseAddrPort("10.13.0.200:0"), netip.MustParseAddrPort("[::1]:53")},
		{false, "udp", netip.MustParseAddrPort("[::1]:0"), netip.MustParseAddrPort("10.13.0.2:53")},
		{false, "tcp", netip.MustParseAddrPort("10.13.0.1:8081"), netip.MustParseAddrPort("[fd13::2]:80")},
	}, bindings)

	for _, tc := range []struct {
		name, direction, protocol, listen, target, want string
	}{
		{"wildcard after specific", "host_to_mesh", "tcp", "0.0.0.0:8081", "10.13.0.2:80", "forwards[5].listen: duplicate"},
		{"broadcast target", "host_to_mesh", "udp", "127.0.0.1:0", "255.255.255.255:53", "forwards[5].target"},
		{"missing direction", "", "tcp", ":8081", "127.0.0.1:80", "forwards[5].direction"},
		{"unknown direction", "mesh", "tcp", ":8081", "127.0.0.1:80", "forwards[5].direction"},
		{"missing protocol", "mesh_to_host", "", ":8081", "127.0.0.1:80", "forwards[5].protocol"},
		{"another member", "mesh_to_host", "tcp", "[fd13::2]:80", "127.0.0.1:80", "forwards[5].listen"},
		{"unassigned VIP", "mesh_to_host", "tcp", "10.13.0.201:80", "127.0.0.1:80", "forwards[5].listen"},
		{"overlapping host listener", "host_to_mesh", "tcp", "127.0.0.1:8080", "10.13.0.2:80", "forwards[5].listen: duplicate"},
		{"overlapping dual-stack listener", "mesh_to_host", "tcp", "[fd13::1]:8080", "127.0.0.1:80", "forwards[5].listen: duplicate"},
		{"host listener needs an IP", "host_to_mesh", "tcp", ":8081", "10.13.0.2:80", "forwards[5].listen"},
		{"target port zero", "host_to_mesh", "udp", "127.0.0.1:0", "[fd13::2]:0", "forwards[5].target"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			next := c
			next.Forwards = append(slices.Clip(c.Forwards), forwardRule{tc.direction, tc.protocol, tc.listen, tc.target})
			_, err := next.forwardBindings(local)
			require.ErrorContains(t, err, tc.want)
		})
	}
}

func TestForwardListenerScopes(t *testing.T) {
	var c settings
	c.Interface.Mode = "netstack"
	for _, listen := range []string{"127.0.0.1:80", "127.0.0.2:80", "[::]:80", "127.0.0.1:0", "127.0.0.1:0"} {
		c.Forwards = append(c.Forwards, forwardRule{"host_to_mesh", "tcp", listen, "10.13.0.2:80"})
	}
	c.Forwards = append(c.Forwards, forwardRule{"host_to_mesh", "udp", "0.0.0.0:80", "10.13.0.2:80"})
	got, err := c.forwardBindings(pki.Addresses{})
	require.NoError(t, err)
	require.Len(t, got, len(c.Forwards))

	c.Forwards = append(c.Forwards, c.Forwards[1])
	_, err = c.forwardBindings(pki.Addresses{})
	require.ErrorContains(t, err, "forwards[6].listen: duplicate 127.0.0.2:80")
}

func BenchmarkForwardBindings(b *testing.B) {
	for _, size := range []int{4, 128, 1024} {
		b.Run(strconv.Itoa(size), func(b *testing.B) {
			var c settings
			c.Interface.Mode = "netstack"
			for i := range size {
				c.Forwards = append(c.Forwards, forwardRule{"host_to_mesh", "tcp", "127.0.0.1:" + strconv.Itoa(10000+i), "10.13.0.2:80"})
			}
			for b.Loop() {
				got, err := c.forwardBindings(pki.Addresses{})
				if err != nil || len(got) != size {
					b.Fatalf("got %d bindings, error %v", len(got), err)
				}
			}
		})
	}
}
