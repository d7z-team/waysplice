package deploycfg

import (
	"net/netip"
	"strings"
	"testing"

	"gopkg.d7z.net/waysplice/pki"

	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"
)

func TestForwardBindings(t *testing.T) {
	var c Deployment
	d := yaml.NewDecoder(strings.NewReader(`interface: {mode: netstack}
anycast_ips: [10.13.0.200]
forwards:
  - {direction: mesh_to_host, protocol: tcp, listen: ':8080', target: '127.0.0.1:18080'}
  - {direction: host_to_mesh, protocol: tcp, listen: '0.0.0.0:8080', target: '[fd13::2]:80'}
  - {direction: mesh_to_host, protocol: udp, listen: '10.13.0.200:0', target: '[::1]:53'}
  - {direction: host_to_mesh, protocol: udp, listen: '[::1]:0', target: '10.13.0.2:53'}
  - {direction: host_to_mesh, protocol: tcp, listen: '10.13.0.1:8081', target: '[fd13::2]:80'}
`))
	d.KnownFields(true)
	require.NoError(t, d.Decode(&c))
	id := pki.Identity{Addresses: pki.Addresses{IPv4: netip.MustParseAddr("10.13.0.1"), IPv6: netip.MustParseAddr("fd13::1")}}
	bindings, err := c.Bindings(id)
	require.NoError(t, err)
	require.Equal(t, []Binding{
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
			next.Forwards = append([]Forward(nil), c.Forwards...)
			next.Forwards = append(next.Forwards, Forward{tc.direction, tc.protocol, tc.listen, tc.target})
			_, err := next.Bindings(id)
			require.ErrorContains(t, err, tc.want)
		})
	}
}
