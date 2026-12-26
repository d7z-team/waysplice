package firewall

import (
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestStateAndPolicyChanges(t *testing.T) {
	var tr Tracker
	now := time.Now()
	cfg := Config{Outbound: []Rule{{Proto: "udp", Port: "53", Groups: []string{"Ops"}}}}
	policy, err := Compile(cfg)
	require.NoError(t, err)
	send := udpPacket(member.Local.IPv4, remote4, 9000, 53)
	reply := udpPacket(remote4, member.Local.IPv4, 53, 9000)
	require.True(t, tr.Allow(policy, &member, send, false, false, false, now))
	require.False(t, tr.Allow(policy, &member, reply, true, false, true, now))
	require.True(t, tr.Allow(policy, &member, send, false, false, true, now))
	require.False(t, tr.Allow(policy, &member, udpPacket(remote4, member.Local.IPv4, 53, 9001), true, false, true, now))
	replacement := member
	replacement.Binding[0]++
	require.False(t, tr.Allow(policy, &replacement, reply, true, false, true, now))
	policy, err = Compile(cfg)
	require.NoError(t, err)
	require.True(t, tr.Allow(policy, &member, reply, true, false, true, now.Add(time.Minute)))
	require.True(t, tr.Allow(policy, &member, reply, true, false, false, now.Add(3*time.Minute)))
	require.False(t, tr.Allow(policy, &member, reply, true, false, true, now.Add(4*time.Minute)))
	require.True(t, tr.Allow(policy, &member, send, false, false, true, now.Add(5*time.Minute)))
	cfg.Outbound[0].Groups = []string{"Admin"}
	policy, err = Compile(cfg)
	require.NoError(t, err)
	require.False(t, tr.Allow(policy, &member, reply, true, false, true, now.Add(5*time.Minute)))
	require.Empty(t, tr.flows)
}

func TestForwardFlowScope(t *testing.T) {
	host := netip.MustParseAddr("2001:db8::5")
	out := udpPacket(host, remote6, 8100, 53)
	reply := udpPacket(remote6, host, 53, 8100)
	now := time.Now()
	var tr Tracker
	cfg := Config{Forward: []Rule{{Direction: ForwardOut, Proto: "udp", Port: "53", Groups: []string{"Ops"}, CIDR: "fd00::/64"}}}
	p, err := Compile(cfg)
	require.NoError(t, err)
	require.False(t, tr.Allow(p, &member, udpPacket(remote6, host, 8100, 53), true, false, true, now))
	require.False(t, tr.Allow(p, &member, udpPacket(host, remote6, 8100, 54), false, false, true, now))
	require.True(t, tr.Allow(p, &member, out, false, false, true, now))
	require.True(t, tr.Allow(p, &member, reply, true, false, true, now))

	other := member
	other.LocalVIPs = []netip.Addr{host}
	require.False(t, tr.Allow(p, &other, reply, true, false, true, now))
	cfg.Forward[0].Direction = ForwardIn
	p, err = Compile(cfg)
	require.NoError(t, err)
	require.False(t, tr.Allow(p, &member, reply, true, false, true, now))
	require.Empty(t, tr.flows)
}

func TestTCPState(t *testing.T) {
	policy, err := Compile(Config{Outbound: []Rule{}, Inbound: []Rule{{Proto: "tcp", Port: "443", Peer: "any"}}})
	require.NoError(t, err)
	now := time.Now()
	var tr Tracker
	tcpPacket := func(in bool, flags byte, elapsed time.Duration) bool {
		b := make([]byte, 20)
		src, dst := remote4, member.Local.IPv4
		b[0], b[1], b[2], b[3], b[12], b[13] = 0xff, 0xff, 1, 187, 0x50, flags
		if !in {
			src, dst = dst, src
			b[0], b[1], b[2], b[3] = b[2], b[3], b[0], b[1]
		}
		return tr.Allow(policy, &member, datagram(src, dst, 6, b...), in, false, true, now.Add(elapsed))
	}
	require.True(t, tcpPacket(true, 2, 0))
	require.True(t, tcpPacket(false, 18, 0))
	require.False(t, tcpPacket(false, 2, time.Second))
	require.True(t, tcpPacket(false, 16, 11*time.Minute))
	require.False(t, tcpPacket(false, 16, 23*time.Minute))
	require.True(t, tcpPacket(true, 2, 24*time.Minute))
	require.True(t, tcpPacket(false, 17, 24*time.Minute))
	require.False(t, tcpPacket(false, 16, 24*time.Minute+30*time.Second))
	require.True(t, tcpPacket(true, 2, 25*time.Minute))
	require.True(t, tcpPacket(false, 4, 25*time.Minute))
	require.Empty(t, tr.flows)
}

func TestEchoAndRelatedErrors(t *testing.T) {
	policy, err := Compile(Config{Outbound: []Rule{{Proto: "icmp", Peer: "any"}, {Proto: "tcp", Port: "443", Peer: "any"}}})
	require.NoError(t, err)
	for _, tc := range []struct {
		local, remote                      netip.Addr
		proto, request, reply, unreachable byte
	}{{member.Local.IPv4, remote4, 1, 8, 0, 3}, {member.Local.IPv6, remote6, 58, 128, 129, 1}} {
		var tr Tracker
		now := time.Now()
		request := datagram(tc.local, tc.remote, tc.proto, tc.request, 0, 0, 0, 0, 11, 0, 1)
		response := datagram(tc.remote, tc.local, tc.proto, tc.reply, 0, 0, 0, 0, 11, 0, 1)
		require.True(t, tr.Allow(policy, &member, request, false, false, true, now))
		require.True(t, tr.Allow(policy, &member, response, true, false, true, now.Add(10*time.Second)))
		response[len(response)-3]++
		require.False(t, tr.Allow(policy, &member, response, true, false, true, now.Add(11*time.Second)))
		response[len(response)-3]--
		response[len(response)-8] = tc.request
		require.False(t, tr.Allow(policy, &member, response, true, false, true, now.Add(12*time.Second)))
		response[len(response)-8] = tc.reply
		require.False(t, tr.Allow(policy, &member, response, true, false, true, now.Add(30*time.Second)))

		segment := make([]byte, 20)
		segment[0], segment[2], segment[3], segment[12], segment[13] = 20, 1, 187, 0x50, 2
		outgoing := datagram(tc.local, tc.remote, 6, segment...)
		quote := outgoing[:len(outgoing)-12]
		related := datagram(tc.remote, tc.local, tc.proto, append([]byte{tc.unreachable, 0, 0, 0, 0, 0, 0, 0}, quote...)...)
		require.False(t, tr.Allow(policy, &member, related, true, false, true, now))
		require.True(t, tr.Allow(policy, &member, outgoing, false, false, true, now))
		require.True(t, tr.Allow(policy, &member, related, true, false, true, now.Add(time.Minute)))
		related[len(related)-8]++
		require.False(t, tr.Allow(policy, &member, related, true, false, true, now.Add(time.Minute)))
		related[len(related)-8]--
		require.False(t, tr.Allow(policy, &member, related, true, false, true, now.Add(12*time.Minute)))
	}
}

func TestConcurrentEchoIdentifiers(t *testing.T) {
	var tracker Tracker
	both := []Rule{{Proto: "icmp", Peer: "any"}}
	p, err := Compile(Config{Inbound: both, Outbound: both})
	require.NoError(t, err)
	now := time.Now()
	for _, inbound := range []bool{false, true} {
		src, dst := member.Local.IPv4, remote4
		if inbound {
			src, dst = dst, src
		}
		require.True(t, tracker.Allow(p, &member, datagram(src, dst, 1, 8, 0, 0, 0, 0, 7, 0, 1), inbound, false, true, now))
	}
	require.Equal(t, 2, p.Status(&tracker).ActiveFlows)
	p, err = Compile(Config{Outbound: both})
	require.NoError(t, err)
	require.True(t, tracker.Allow(p, &member, datagram(remote4, member.Local.IPv4, 1, 0, 0, 0, 0, 0, 7, 0, 1), true, false, true, now))
}

func TestFlowLimit(t *testing.T) {
	var tr Tracker
	now := time.Now()
	policy, err := Compile(Config{Inbound: []Rule{{Proto: "udp", Peer: "any", Port: "53"}}})
	require.NoError(t, err)
	for i := 1; i <= maxFlows; i++ {
		if !tr.Allow(policy, &member, udpPacket(remote4, member.Local.IPv4, uint16(i), 53), true, false, true, now) {
			t.Fatal(i)
		}
	}
	extra := udpPacket(remote4, member.Local.IPv4, maxFlows+1, 53)
	require.False(t, tr.Allow(policy, &member, extra, true, false, true, now))
	require.True(t, tr.Allow(policy, &member, udpPacket(remote4, member.Local.IPv4, 1, 53), true, false, true, now.Add(time.Minute)))
	tr.Expire(now.Add(3 * time.Minute))
	require.Equal(t, 1, policy.Status(&tr).ActiveFlows)
	require.True(t, tr.Allow(policy, &member, extra, true, false, true, now.Add(3*time.Minute)))
}
