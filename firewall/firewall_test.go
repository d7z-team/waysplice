package firewall

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"gopkg.d7z.net/waysplice/pki"

	"github.com/stretchr/testify/require"
)

var (
	member  = Peer{ID: pki.PeerID{1}, Groups: []string{"Ops", "web"}, Local: pki.Addresses{IPv4: netip.MustParseAddr("10.0.0.1"), IPv6: netip.MustParseAddr("fd00::1")}, Binding: [32]byte{1}}
	remote4 = netip.MustParseAddr("10.0.0.2")
	remote6 = netip.MustParseAddr("fd00::2")
)

func datagram(src, dst netip.Addr, proto byte, payload ...byte) []byte {
	if src.Is4() {
		b := make([]byte, 20, 20+len(payload))
		b[0], b[9] = 0x45, proto
		binary.BigEndian.PutUint16(b[2:], uint16(cap(b)))
		copy(b[12:], src.AsSlice())
		copy(b[16:], dst.AsSlice())
		return append(b, payload...)
	}
	b := make([]byte, 40, 40+len(payload))
	b[0], b[6] = 0x60, proto
	binary.BigEndian.PutUint16(b[4:], uint16(len(payload)))
	copy(b[8:], src.AsSlice())
	copy(b[24:], dst.AsSlice())
	return append(b, payload...)
}

func udpPacket(src, dst netip.Addr, sport, dport uint16) []byte {
	return datagram(src, dst, 17, byte(sport>>8), byte(sport), byte(dport>>8), byte(dport), 0, 8, 0, 0)
}

func TestRuleConditions(t *testing.T) {
	r := Rule{Proto: "udp", Port: "80-82", Groups: []string{"web", "Ops"}, Peer: member.ID.String(), CIDR: "10.0.0.0/24"}
	p, err := Compile(Config{Inbound: []Rule{r, {Proto: "udp", Port: "53", CIDR: "fd00::/64"}}})
	require.NoError(t, err)
	r.Groups[0] = "mutated"
	var tracker Tracker
	check := func(peer Peer, src, dst netip.Addr, port uint16, want bool) {
		t.Helper()
		got := tracker.Allow(p, &peer, udpPacket(src, dst, 80, port), true, false, false, time.Now())
		require.Equal(t, want, got)
	}
	for _, port := range []uint16{79, 80, 81, 82, 83} {
		check(member, remote4, member.Local.IPv4, port, port >= 80 && port <= 82)
	}
	check(member, remote6, member.Local.IPv6, 53, true)
	check(member, remote6, member.Local.IPv6, 80, false)
	check(member, netip.MustParseAddr("10.0.1.2"), member.Local.IPv4, 80, false)
	for _, groups := range [][]string{nil, {"Ops"}, {"ops", "web"}, {"web"}} {
		other := member
		other.Groups = groups
		check(other, remote4, member.Local.IPv4, 80, false)
	}
	other := member
	other.ID[0]++
	check(other, remote4, member.Local.IPv4, 80, false)
	vip := netip.MustParseAddr("10.0.0.55")
	check(member, remote4, vip, 80, false)
	other = member
	other.LocalVIPs = []netip.Addr{vip}
	check(other, remote4, vip, 80, true)
	p, err = Compile(Config{Inbound: []Rule{{Proto: "any", LocalCIDR: "10.0.0.55/32", Peer: "any"}}})
	require.NoError(t, err)
	check(other, remote4, vip, 80, true)
	check(member, remote4, member.Local.IPv4, 80, false)
	require.False(t, tracker.Allow(p, &member, udpPacket(vip, remote4, 80, 80), false, false, false, time.Now()))
	require.Empty(t, tracker.flows)
}

func TestInvalidRules(t *testing.T) {
	for _, r := range []Rule{
		{Peer: "any"},
		{Proto: "TCP", Peer: "any", Port: "any"},
		{Proto: "any", LocalCIDR: "any"},
		{Proto: "any", Peer: "deadbeef"},
		{Proto: "icmp", Port: "any", Peer: "any"},
		{Proto: "any", Peer: strings.Repeat("0", 64)},
		{Proto: "any", CIDR: "10.0.0.1/24"},
		{Proto: "any", CIDR: "::ffff:10.0.0.0/120"},
		{Proto: "any", Peer: "any", LocalCIDR: "fd00::"},
		{Proto: "any", Groups: []string{"Ops", "Ops"}},
	} {
		_, err := Compile(Config{Outbound: []Rule{r}})
		require.ErrorContains(t, err, "firewall.outbound[0]", r)
	}
	for _, port := range []string{"", "0", "65536", "1-0", "80-22", "22-", "1-2-3", " 80", "80,443"} {
		_, err := Compile(Config{Inbound: []Rule{{Proto: "tcp", Peer: "any", Port: port}}})
		require.ErrorContains(t, err, "port")
	}
}

func TestFragmentsAndHeaders(t *testing.T) {
	narrow, err := Compile(Config{Inbound: []Rule{{Proto: "udp", Port: "53", Peer: "any"}}})
	require.NoError(t, err)
	wide, err := Compile(Config{Inbound: []Rule{{Proto: "udp", Port: "any", Peer: "any"}}})
	require.NoError(t, err)
	all, err := Compile(Config{Inbound: []Rule{{Proto: "any", Peer: "any", LocalCIDR: "any"}}})
	require.NoError(t, err)
	var tracker Tracker
	allow := func(p *Policy, b []byte, group bool) bool {
		return tracker.Allow(p, &member, b, true, group, true, time.Now())
	}
	v4 := udpPacket(remote4, member.Local.IPv4, 1000, 53)
	v4[6] = 0x20
	v4[25] = 16
	v6 := datagram(remote6, member.Local.IPv6, 0, 44, 0, 0, 0, 0, 0, 0, 0, 17, 0, 0, 1, 1, 2, 3, 4, 0, 50, 0, 53, 0, 16, 0, 0)
	for _, b := range [][]byte{v4, v6} {
		require.True(t, allow(narrow, b, false))
		b[len(b)-5] = 54
		require.False(t, allow(narrow, b, false))
		b[len(b)-5] = 53
		if b[0]>>4 == 4 {
			b[6], b[7] = 0, 1
		} else {
			b[51] = 8
		}
		require.False(t, allow(narrow, b, false))
		require.True(t, allow(wide, b, false))
	}
	group := udpPacket(remote4, netip.MustParseAddr("239.0.0.1"), 80, 53)
	require.False(t, allow(wide, group, true))
	require.True(t, allow(all, group, true))
	require.Empty(t, tracker.flows)
	for _, bad := range [][]byte{
		nil,
		{0x45},
		v6[:44],
		datagram(remote6, member.Local.IPv6, 44, 59, 0, 0, 1, 1, 2, 3, 4, 0),
		datagram(remote6, member.Local.IPv6, 43, 17, 2, 0, 0, 0, 0, 0, 0),
		datagram(remote6, member.Local.IPv6, 0, make([]byte, 72)...),
		datagram(remote6, member.Local.IPv6, 44, 44, 0, 0, 1, 1, 2, 3, 4, 17, 0, 0, 1, 1, 2, 3, 4),
		datagram(remote4, member.Local.IPv4, 17, 0, 1, 0, 53, 0, 9, 0, 0),
		datagram(remote4, member.Local.IPv4, 6, make([]byte, 20)...),
		datagram(remote4, member.Local.IPv4, 58, make([]byte, 8)...),
	} {
		require.False(t, allow(all, bad, false), "%x", bad)
	}
}

func BenchmarkFirewall(b *testing.B) {
	pkt := udpPacket(remote4, member.Local.IPv4, 4000, 443)
	for _, count := range []int{16, 128, 1024} {
		rules := make([]Rule, count)
		for i := range rules {
			rules[i] = Rule{Proto: "udp", Port: "443", Groups: []string{"Group" + strconv.Itoa(i)}}
		}
		rules[count-1].Groups = slices.Clone(member.Groups)
		policy, err := Compile(Config{Inbound: rules})
		require.NoError(b, err)
		for _, cached := range []bool{false, true} {
			b.Run(fmt.Sprintf("%d/cached=%t", count, cached), func(b *testing.B) {
				var t Tracker
				require.True(b, t.Allow(policy, &member, pkt, true, false, cached, time.Now()))
				b.ReportAllocs()
				for b.Loop() {
					if !t.Allow(policy, &member, pkt, true, false, cached, time.Now()) {
						b.Fatal("denied")
					}
				}
			})
		}
	}
}
