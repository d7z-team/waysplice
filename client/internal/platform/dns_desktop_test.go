//go:build (linux && !android) || windows || (darwin && !ios)

package platform

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/net/dns/dnsmessage"
)

func TestUplinkResolvers(t *testing.T) {
	var servers resolverList
	servers.add(netip.MustParseAddr("127.0.0.53"), 0)
	servers.add(netip.MustParseAddr("::ffff:192.0.2.1"), 2)
	servers.add(netip.MustParseAddr("192.0.2.1"), 2)
	servers.add(netip.MustParseAddr("fe80::1"), 0)
	servers.add(netip.MustParseAddr("fe80::1"), 3)
	servers.add(netip.MustParseAddr("fe80::1%en0"), 0)
	require.Equal(t, resolverList{
		netip.MustParseAddrPort("192.0.2.1:53"),
		netip.MustParseAddrPort("[fe80::1%3]:53"),
		netip.MustParseAddrPort("[fe80::1%en0]:53"),
	}, servers)
}

func TestUplinkResolution(t *testing.T) {
	target, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer target.Close()
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	defer server.Close()
	addr := server.LocalAddr().(*net.UDPAddr).AddrPort()
	go func() {
		buf := make([]byte, 1500)
		for {
			n, peer, err := server.ReadFromUDP(buf)
			if err != nil {
				return
			}
			var query dnsmessage.Message
			if query.Unpack(buf[:n]) != nil || len(query.Questions) != 1 {
				continue
			}
			q := query.Questions[0]
			query.Response = true
			query.RecursionAvailable = true
			if q.Type == dnsmessage.TypeA && q.Name.String() == "crl.example." {
				query.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class, Type: q.Type}, Body: &dnsmessage.AResource{A: [4]byte{127, 0, 0, 1}}}}
			}
			raw, e := query.Pack()
			if e == nil {
				_, _ = server.WriteToUDP(raw, peer)
			}
		}
	}()
	var queries, connects atomic.Int32
	d := &net.Dialer{Control: func(_, address string, _ syscall.RawConn) error {
		switch address {
		case addr.String():
			queries.Add(1)
		case target.Addr().String():
			connects.Add(1)
		default:
			return errors.New("unexpected uplink " + address)
		}
		return nil
	}}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	lookup := physicalResolver([]netip.AddrPort{addr})
	_, port, err := net.SplitHostPort(target.Addr().String())
	require.NoError(t, err)
	conn, err := lookup.dialTCP(ctx, d, "tcp4", net.JoinHostPort("crl.example", port))
	require.NoError(t, err)
	require.NoError(t, conn.Close())
	count := queries.Load()
	require.Positive(t, count)
	conn, err = lookup.dialTCP(ctx, d, "tcp4", target.Addr().String())
	require.NoError(t, err)
	require.NoError(t, conn.Close())
	require.Equal(t, count, queries.Load())
	require.EqualValues(t, 2, connects.Load())
}
