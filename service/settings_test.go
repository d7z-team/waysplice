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
	anycast := []netip.Addr{netip.MustParseAddr("10.13.0.200")}
	rules := []ForwardRule{
		{Direction: "mesh_to_host", Protocol: "tcp", Listen: ":8080", Target: "127.0.0.1:18080", ProxyProtocol: "v1"},
		{Direction: "host_to_mesh", Protocol: "tcp", Listen: "0.0.0.0:8080", Target: "[fd13::2]:80"},
		{Direction: "mesh_to_host", Protocol: "udp", Listen: "10.13.0.200:0", Target: "[::1]:53", ProxyProtocol: "v2"},
		{Direction: "host_to_mesh", Protocol: "udp", Listen: "[::1]:0", Target: "10.13.0.2:53"},
		{Direction: "host_to_mesh", Protocol: "tcp", Listen: "10.13.0.1:8081", Target: "[fd13::2]:80"},
	}
	local := pki.Addresses{IPv4: netip.MustParseAddr("10.13.0.1"), IPv6: netip.MustParseAddr("fd13::1")}
	bindings, err := parseForwardBindings(rules, local, anycast)
	require.NoError(t, err)
	want := slices.Concat(rules[:1], rules)
	want[0].Listen, want[1].Listen = "10.13.0.1:8080", "[fd13::1]:8080"
	require.Len(t, bindings, len(want))
	for i, b := range bindings {
		got := ForwardRule{
			Direction: b.Direction, Protocol: b.Protocol, Listen: b.Listen.String(), Target: b.Target.String(), ProxyProtocol: b.ProxyProtocol,
		}
		require.Equal(t, want[i], got)
	}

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
			next := append(slices.Clip(rules), ForwardRule{Direction: tc.direction, Protocol: tc.protocol, Listen: tc.listen, Target: tc.target})
			_, err := parseForwardBindings(next, local, anycast)
			require.ErrorContains(t, err, tc.want)
		})
	}
}

func TestForwardListenerScopes(t *testing.T) {
	var rules []ForwardRule
	for _, listen := range []string{"127.0.0.1:80", "127.0.0.2:80", "[::]:80", "127.0.0.1:0", "127.0.0.1:0"} {
		rules = append(rules, ForwardRule{Direction: "host_to_mesh", Protocol: "tcp", Listen: listen, Target: "10.13.0.2:80"})
	}
	rules = append(rules, ForwardRule{Direction: "host_to_mesh", Protocol: "udp", Listen: "0.0.0.0:80", Target: "10.13.0.2:80"})
	got, err := parseForwardBindings(rules, pki.Addresses{}, nil)
	require.NoError(t, err)
	require.Len(t, got, len(rules))

	rules = append(rules, rules[1])
	_, err = parseForwardBindings(rules, pki.Addresses{}, nil)
	require.ErrorContains(t, err, "forwards[6].listen: duplicate 127.0.0.2:80")
}

func BenchmarkForwardBindings(b *testing.B) {
	for _, size := range []int{4, 128, 1024} {
		b.Run(strconv.Itoa(size), func(b *testing.B) {
			var rules []ForwardRule
			for i := range size {
				rules = append(rules, ForwardRule{Direction: "host_to_mesh", Protocol: "tcp", Listen: "127.0.0.1:" + strconv.Itoa(10000+i), Target: "10.13.0.2:80"})
			}
			for b.Loop() {
				got, err := parseForwardBindings(rules, pki.Addresses{}, nil)
				if err != nil || len(got) != size {
					b.Fatalf("got %d bindings, error %v", len(got), err)
				}
			}
		})
	}
}
