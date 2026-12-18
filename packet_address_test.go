package waysplice

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestPacketRejectsMalformedLengthsAndMappedAddresses(t *testing.T) {
	good := testIPv4(netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.2"), "abc")
	shortHeader, longHeader := slices.Clone(good), slices.Clone(good)
	shortHeader[0], longHeader[0] = 0x44, 0x4f
	v6 := make([]byte, 40)
	v6[0] = 0x60
	copy(v6[8:24], netip.MustParseAddr("::ffff:10.0.0.1").AsSlice())
	copy(v6[24:40], netip.MustParseAddr("2001:db8::1").AsSlice())
	for _, bad := range [][]byte{nil, {0x70}, good[:19], good[:20], shortHeader, longHeader, v6, v6[:39], make([]byte, MaxIPPacketSize+1)} {
		_, err := parseInnerPacket(bad)
		require.ErrorIs(t, err, ErrInvalidPacketAddress)
	}
}

func TestIPv6FlowAndExpiry(t *testing.T) {
	packet := testIPv6(netip.MustParseAddr("fd13::1"), netip.MustParseAddr("fd13::2"), 72)
	ip, err := parseInnerPacket(packet)
	require.NoError(t, err)
	// Destination options, a 16-byte Authentication Header, then UDP.
	packet[6], packet[40], packet[48], packet[49] = 60, 51, 17, 2
	copy(packet[64:], []byte{0x12, 0x34, 0, 53})
	flow := packetFlow(ip, packet)
	require.EqualValues(t, 17, flow.protocol)
	require.EqualValues(t, 0x12340035, flow.ports)
	require.True(t, mayReportExpiry(packet))
	packet[48] = 58
	for _, kind := range []byte{1, 2, 3, 4, 137} {
		packet[64] = kind
		require.False(t, mayReportExpiry(packet))
	}
	packet[48], packet[49] = 17, 255
	require.Zero(t, packetFlow(ip, packet).ports)
	require.False(t, mayReportExpiry(packet))

	// A gateway must see the same flow for every fragment, including the first.
	packet[40], packet[48], packet[49], packet[51] = 44, 17, 0, 1
	packet[56] = 1
	first := packetFlow(ip, packet)
	require.EqualValues(t, 17, first.protocol)
	require.Zero(t, first.ports)
	require.True(t, mayReportExpiry(packet))
	packet[51], packet[56] = 8, 2
	require.Equal(t, first, packetFlow(ip, packet))
	require.False(t, mayReportExpiry(packet))

	// A first fragment can carry another extension before ICMPv6.
	packet[6], packet[48], packet[51] = 0, 60, 1
	packet[56], packet[64] = 58, 128
	require.True(t, mayReportExpiry(packet))
	packet[64] = 3
	require.False(t, mayReportExpiry(packet))
	packet[41] = 255
	require.False(t, mayReportExpiry(packet))
}
