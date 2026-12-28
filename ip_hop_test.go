package waysplice

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"net/netip"
	"slices"
	"testing"
	"time"

	"gopkg.d7z.net/waysplice/firewall"
	"gopkg.d7z.net/waysplice/internal/cms"
	"gopkg.d7z.net/waysplice/internal/protocol"
	"gopkg.d7z.net/waysplice/pki"

	"github.com/stretchr/testify/require"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
)

func TestRelayHopLimits(t *testing.T) {
	f := newFixture(t, "tcp", "both", "udp", "udp")
	for i := range f.opts {
		f.cfg.Members[i].Restricted = true
		f.cfg.Members[i].Transit = i == 1 || i == 2
		if i > 0 {
			f.link(i-1, i)
		}
	}
	f.cfg.EnableBroadcast, f.cfg.EnableMulticast = true, true
	f.start()
	a, r1, r2, b := f.nodes[0], f.nodes[1], f.nodes[2], f.nodes[3]
	for i := 1; i < len(f.nodes); i++ {
		require.NoError(t, f.nodes[i-1].ConnectPeerID(t.Context(), f.nodes[i].ID()))
	}
	require.NoError(t, a.ConnectPeerID(t.Context(), b.ID()))
	require.Eventually(t, func() bool { return b.preferredSession(a.ID(), false) != nil }, time.Second, time.Millisecond)
	for _, edge := range []struct {
		from, to, relay *Node
		transport       string
	}{{a, b, r1, "tcp"}, {b, a, r2, "udp"}} {
		path, ok := edge.from.PreferredPath(edge.to.ID())
		require.True(t, ok)
		direct, ok := edge.from.PreferredPath(edge.relay.ID())
		require.True(t, ok)
		require.Equal(t, &RelayHop{Addresses: edge.relay.Addresses(), Transport: edge.transport, Endpoint: direct.Endpoint}, path.FirstHop)
	}
	require.NoError(t, r1.SetTransitDraining(true))
	require.NoError(t, r2.SetTransitDraining(true))
	type incoming struct {
		from   PeerID
		packet []byte
	}
	packets := make(chan incoming, 16)
	ports := map[*Node]*IPPort{}
	for _, node := range []*Node{a, b} {
		port, err := node.OpenIPPort(IPPortOptions{CountRelayHops: true, Deliver: func(id PeerID, raw []byte) { packets <- incoming{id, raw} }})
		require.NoError(t, err)
		ports[node] = port
	}
	receive := func(from *Node) []byte {
		t.Helper()
		select {
		case got := <-packets:
			require.Equal(t, from.ID(), got.from)
			return got.packet
		case <-time.After(3 * time.Second):
			t.Fatal("no packet received")
			return nil
		}
	}
	for i, relay := range []*Node{r1, r2} {
		hop := byte(i + 1)
		// IPv4 options and an odd payload exercise the quoted header and checksum.
		v4 := testIPv4(f.ips[0], f.ips[3], string(bytes.Repeat([]byte{1}, 17+i*600)))
		v4[0], v4[8], v4[9] = 0x46, hop, 17
		binary.BigEndian.PutUint16(v4[28:], uint16(len(v4)-24))
		binary.BigEndian.PutUint16(v4[10:], ^checksum.Checksum(v4[:24], 0))
		require.NoError(t, ports[a].WriteIP(PeerID{}, v4))
		reply := receive(relay)
		require.Len(t, reply, min(576, 28+len(v4)))
		require.Equal(t, []byte{11, 0}, reply[20:22])
		require.EqualValues(t, 64-i, reply[8])
		require.Equal(t, relay.Addresses().IPv4.AsSlice(), reply[12:16])
		require.Equal(t, f.ips[0].AsSlice(), reply[16:20])
		require.EqualValues(t, 0xffff, checksum.Checksum(reply[:20], 0))
		require.EqualValues(t, 0xffff, checksum.Checksum(reply[20:], 0))
		require.Equal(t, v4[:len(reply)-28], reply[28:])

		reverse := f.nodes[2-i]
		v6 := testIPv6(b.Addresses().IPv6, a.Addresses().IPv6, 73+i*1300)
		v6[6], v6[7], v6[52] = 6, hop, 0x50
		require.NoError(t, ports[b].WriteIP(PeerID{}, v6))
		reply = receive(reverse)
		require.Len(t, reply, min(1280, 48+len(v6)))
		require.Equal(t, []byte{3, 0}, reply[40:42])
		require.EqualValues(t, 64-i, reply[7])
		require.Equal(t, reverse.Addresses().IPv6.AsSlice(), reply[8:24])
		require.Equal(t, b.Addresses().IPv6.AsSlice(), reply[24:40])
		pseudo := append(slices.Clone(reply[8:40]), 0, 0, reply[4], reply[5], 0, 0, 0, 58)
		require.EqualValues(t, 0xffff, checksum.Checksum(reply[40:], checksum.Checksum(pseudo, 0)))
		require.Equal(t, v6[:len(reply)-48], reply[48:])
	}
	v4 := testUDP4(f.ips[0], f.ips[3], 5000, 53)
	v4[8] = 64
	binary.BigEndian.PutUint16(v4[10:], ^checksum.Checksum(v4[:20], 0))
	require.NoError(t, ports[a].WriteIP(PeerID{}, v4))
	got := receive(a)
	require.EqualValues(t, 64, v4[8])
	require.EqualValues(t, 62, got[8])
	require.EqualValues(t, 0xffff, checksum.Checksum(got[:20], 0))
	v6 := testIPv6(b.Addresses().IPv6, a.Addresses().IPv6, 60)
	v6[6], v6[7] = 17, 3
	binary.BigEndian.PutUint16(v6[44:], uint16(len(v6)-40))
	require.NoError(t, ports[b].WriteIP(PeerID{}, v6))
	require.EqualValues(t, 1, receive(b)[7])
	require.EqualValues(t, 2, ports[a].Stats().RejectedOutbound)
	for _, dst := range []netip.Addr{limitedBroadcast, allHosts} {
		group := testIPv4(f.ips[0], dst, "group")
		group[8] = 1
		require.NoError(t, ports[a].WriteIP(PeerID{}, group))
		require.Equal(t, group, receive(a))
	}
}

func TestIPv4ErrorEligibility(t *testing.T) {
	a, b := netip.MustParseAddr("10.13.0.1"), netip.MustParseAddr("10.13.0.2")
	v4 := testIPv4(a, b, "12345678")
	v4[8], v4[9], v4[20] = 1, 1, 8
	binary.BigEndian.PutUint16(v4[10:], ^checksum.Checksum(v4[:20], 0))
	require.True(t, mayReportExpiry(v4))
	v4[20] = 11
	require.False(t, mayReportExpiry(v4))
	v4[20] = 8
	v4[7] = 1
	binary.BigEndian.PutUint16(v4[10:], 0)
	binary.BigEndian.PutUint16(v4[10:], ^checksum.Checksum(v4[:20], 0))
	require.False(t, mayReportExpiry(v4))
}

func TestCircuitProbeBindingAndPathSwitch(t *testing.T) {
	f := newFixture(t, "tcp", "tcp", "tcp")
	f.link(0, 1)
	f.link(1, 2)
	f.cfg.Members[1].Transit = true
	allow := firewall.Config{Outbound: []firewall.Rule{{Proto: "udp", Peer: f.cfg.Members[2].ID.String(), Port: "53"}}}
	f.opts[0].Firewall = allow
	revoked := make(chan error, 1)
	f.opts[0].InboundPolicy = func(PeerID, netip.Addr, netip.Addr) bool {
		revoked <- f.nodes[0].ApplyFirewall(firewall.Config{Outbound: []firewall.Rule{}})
		return true
	}
	f.start()
	a, relay, b := f.nodes[0], f.nodes[1], f.nodes[2]
	ctx := t.Context()
	require.NoError(t, a.SetPeerPathPolicy(b.ID(), RelayOnly))
	require.NoError(t, a.ConnectPeerID(ctx, b.ID()))
	s := a.preferredSession(b.ID(), false)
	require.NotNil(t, s)
	require.Equal(t, []PeerID{a.ID(), relay.ID(), b.ID()}, s.path)

	req := protocol.CircuitProbe{Hop: 1, Nonce: make([]byte, probeNonceSize)}
	rand.Read(req.Nonce)
	response, err := s.lease.probeLeg(ctx, 0, req)
	require.NoError(t, err)
	policy := a.policy.Load()
	require.False(t, bytes.Contains(response, f.ca.Raw))
	require.True(t, bytes.Contains(response, relay.cred.Load().Grant[0]))
	signer, _, err := s.verifyCircuitProbe(ctx, policy, req, response)
	require.NoError(t, err)
	require.Equal(t, relay.ID(), signer.ID)

	bad := req
	bad.Nonce = bytes.Clone(req.Nonce)
	bad.Nonce[0] ^= 1
	_, _, err = s.verifyCircuitProbe(ctx, policy, bad, response)
	require.ErrorIs(t, err, ErrPathPolicy)
	for _, test := range []struct {
		node *Node
		path []PeerID
	}{
		{b, s.path},
		{relay, []PeerID{b.ID(), relay.ID(), a.ID()}},
	} {
		signed, err := pki.SignObject(policy.cluster.Network(), "circuit-probe", probeChallenge(req, test.path), test.node.cred.Load().cmsSigner)
		require.NoError(t, err)
		wire, err := (cms.Object{DER: signed}).Forward(f.ca)
		require.NoError(t, err)
		_, _, err = s.verifyCircuitProbe(ctx, policy, req, wire)
		require.ErrorIs(t, err, ErrPathPolicy)
	}
	bad = req
	bad.StreamId = circuitStreamID(s.lease.ends[0]) ^ 1
	_, err = s.lease.legs[0].request(ctx, protocol.Op_CIRCUIT_PROBE, &bad, pki.MaxDocument)
	require.Error(t, err)
	bad = req
	bad.Hop = 2
	_, err = s.lease.probeLeg(ctx, 0, bad)
	require.Error(t, err)

	results := make(chan TransmitResult, 3)
	reports, received := make(chan []byte, 3), make(chan []byte, 3)
	port, err := a.OpenIPPort(IPPortOptions{
		CountRelayHops:  true,
		Deliver:         func(_ PeerID, b []byte) { reports <- b },
		ObserveTransmit: func(r TransmitResult) { results <- r },
	})
	require.NoError(t, err)
	_, err = b.OpenIPPort(IPPortOptions{Deliver: func(_ PeerID, b []byte) { received <- b }})
	require.NoError(t, err)
	packet := testIPv6(a.Addresses().IPv6, b.Addresses().IPv6, 48)
	packet[6], packet[7] = 17, 1
	binary.BigEndian.PutUint16(packet[42:], 54)
	binary.BigEndian.PutUint16(packet[44:], 8)
	require.NoError(t, port.WriteIP(PeerID{}, packet))
	require.Eventually(t, func() bool { return len(results) == 1 }, time.Second, time.Millisecond)
	require.ErrorIs(t, (<-results).Err, ErrFirewallDenied)
	// Withdrawal in the host callback invalidates an already signed response.
	binary.BigEndian.PutUint16(packet[42:], 53)
	require.NoError(t, port.WriteIP(PeerID{}, packet))
	require.Eventually(t, func() bool { return len(revoked) == 1 && len(results) == 1 && len(a.circuitProbeSlots) == 0 }, 3*time.Second, time.Millisecond)
	require.NoError(t, <-revoked)
	require.ErrorIs(t, (<-results).Err, ErrHopLimitExceeded)
	require.Empty(t, reports)
	require.NoError(t, a.ApplyFirewall(allow))

	// A saturated relay may suppress the error without blocking the next packet.
	relay.circuitProbeRate.SetBurst(0)
	require.NoError(t, port.WriteIP(PeerID{}, packet))
	packet[7] = 9
	require.NoError(t, port.WriteIP(PeerID{}, packet))
	require.Eventually(t, func() bool {
		return len(results) == 2 && len(received) != 0 && len(a.circuitProbeSlots) == 0
	}, 3*time.Second, time.Millisecond)
	expired := <-results
	require.ErrorIs(t, expired.Err, ErrHopLimitExceeded)
	require.Equal(t, s.path, expired.Circuit)
	require.NoError(t, (<-results).Err)
	require.Empty(t, reports)
	require.EqualValues(t, 8, (<-received)[7])

	require.NoError(t, a.SetPeerPathPolicy(b.ID(), DirectOnly))
	packet[7] = 1
	require.NoError(t, port.WriteIP(PeerID{}, packet))
	require.Eventually(t, func() bool { return len(results) == 1 && len(received) == 1 }, 3*time.Second, time.Millisecond)
	direct := <-results
	require.NoError(t, direct.Err)
	require.Equal(t, "tcp", direct.Transport)
	require.Equal(t, packet, <-received)
}
