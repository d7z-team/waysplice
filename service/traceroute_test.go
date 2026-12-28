package service

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"gopkg.d7z.net/waysplice/service/localapi"

	"github.com/stretchr/testify/require"
	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

func TestTraceReply(t *testing.T) {
	for _, tc := range []struct {
		dst, router                          string
		request, reply, expired, unreachable icmp.Type
	}{
		{"192.0.2.2", "192.0.2.1", ipv4.ICMPTypeEcho, ipv4.ICMPTypeEchoReply, ipv4.ICMPTypeTimeExceeded, ipv4.ICMPTypeDestinationUnreachable},
		{"2001:db8::2", "2001:db8::1", ipv6.ICMPTypeEchoRequest, ipv6.ICMPTypeEchoReply, ipv6.ICMPTypeTimeExceeded, ipv6.ICMPTypeDestinationUnreachable},
	} {
		t.Run(tc.dst, func(t *testing.T) {
			dst, router := netip.MustParseAddr(tc.dst), netip.MustParseAddr(tc.router)
			trace := traceSocket{dst: dst, echo: tc.request}
			wire := func(typ icmp.Type, code int, body icmp.MessageBody) []byte {
				t.Helper()
				b, err := (&icmp.Message{Type: typ, Code: code, Body: body}).Marshal(nil)
				require.NoError(t, err)
				return b
			}
			echo := &icmp.Echo{ID: 0x1234, Seq: 9, Data: []byte("nonce")}
			probe := wire(tc.request, 0, echo)
			reply := wire(tc.reply, 0, echo)
			check := func(b []byte, src netip.Addr, want string) {
				t.Helper()
				got, _ := trace.matchReply(b, src, probe)
				require.Equal(t, want, got)
			}
			check(reply, dst, "reached")
			check(reply, router, "")
			check(probe, dst, "")
			reply[len(reply)-1] ^= 1
			check(reply, dst, "")

			var header []byte
			if dst.Is4() {
				header = make([]byte, 24)
				header[0], header[9] = 0x46, 1
				binary.BigEndian.PutUint16(header[2:], uint16(len(header)+len(probe)))
				copy(header[16:], dst.AsSlice())
			} else {
				header = make([]byte, 48)
				header[0], header[6], header[40] = 0x60, 60, 58
				binary.BigEndian.PutUint16(header[4:], uint16(8+len(probe)))
				copy(header[24:], dst.AsSlice())
			}
			quote := slices.Concat(header, probe)
			expired := func(data []byte) []byte {
				return wire(tc.expired, 0, &icmp.TimeExceeded{Data: data})
			}
			check(expired(quote), router, "hop")
			check(expired(quote[:len(header)+8]), router, "hop")
			check(expired(quote[:len(header)+7]), router, "")
			mpls := &icmp.MPLSLabelStack{Labels: []icmp.MPLSLabel{{Label: 42, S: true, TTL: 1}}}
			check(wire(tc.expired, 0, &icmp.TimeExceeded{Data: quote, Extensions: []icmp.Extension{mpls}}), router, "hop")
			status, code := trace.matchReply(wire(tc.unreachable, 1, &icmp.DstUnreach{Data: quote}), router, probe)
			require.Equal(t, "unreachable", status)
			require.Equal(t, 1, code)
			for _, i := range []int{bytes.Index(header, dst.AsSlice()), len(header), len(header) + 4, len(header) + 7, len(quote) - 1} {
				bad := bytes.Clone(quote)
				bad[i] ^= 1
				check(expired(bad), router, "")
			}
		})
	}
}

type tracePipe struct{ net.Conn }

func (p tracePipe) ReadFrom(buf []byte) (int, net.Addr, error) {
	n, err := p.Read(buf)
	return n, &net.IPAddr{IP: net.IPv4(192, 0, 2, 1)}, err
}

func (p tracePipe) WriteTo(buf []byte, _ net.Addr) (int, error) { return p.Write(buf) }

func TestTraceTimeoutAndCancel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, network := net.Pipe()
		defer network.Close()
		defer client.Close()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var limits []int
		var hops []localapi.TraceHop
		trace := traceSocket{
			PacketConn: tracePipe{client}, dst: netip.MustParseAddr("192.0.2.2"), echo: ipv4.ICMPTypeEcho,
			setHopLimit: func(limit int) error {
				limits = append(limits, limit)
				return nil
			},
		}
		done := make(chan error, 1)
		go func() {
			done <- trace.run(ctx, func(event localapi.TraceEvent) error {
				hops = append(hops, *event.Hop)
				return nil
			})
		}()
		var probe [256]byte
		start := time.Now()
		n, err := network.Read(probe[:])
		require.NoError(t, err)
		time.Sleep(400 * time.Millisecond)
		_, err = network.Write(probe[:n])
		require.NoError(t, err)
		_, err = network.Read(probe[:])
		require.NoError(t, err)
		synctest.Wait()
		cancel()
		require.ErrorIs(t, <-done, context.Canceled)
		require.Equal(t, 500*time.Millisecond, time.Since(start))
		require.Equal(t, []int{1, 2}, limits)
		require.Equal(t, []localapi.TraceHop{{TTL: 1, Status: "timeout"}}, hops)
	})
}
