//go:build !android

package platform

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"gopkg.d7z.net/waysplice/client/internal/profile"

	"github.com/godbus/dbus/v5"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/dns/dnsmessage"
)

type linkManager struct {
	dbus.BusObject
	fail  string
	calls []string
}

func (m *linkManager) CallWithContext(ctx context.Context, method string, _ dbus.Flags, args ...any) *dbus.Call {
	name := strings.TrimPrefix(method, resolveManager+".")
	m.calls = append(m.calls, name+" "+dbus.SignatureOf(args...).String())
	if name == m.fail {
		return &dbus.Call{Err: errors.New("link changed")}
	}
	return &dbus.Call{Err: ctx.Err()}
}

func TestChaosDNSRollback(t *testing.T) {
	dns := profile.DNS{Servers: []string{"10.13.0.200", "fd13::3"}, Search: []string{"corp.example"}}
	want := []string{"SetLinkDNS ia(iay)", "SetLinkDomains ia(sb)", "SetLinkDefaultRoute ib"}
	for i, fail := range []string{"SetLinkDNS", "SetLinkDomains", "SetLinkDefaultRoute", ""} {
		manager := &linkManager{fail: fail}
		ctx, cancel := context.WithCancel(t.Context())
		undo, err := installResolved(ctx, manager, 17, dns)
		cancel()
		if fail != "" {
			require.ErrorContains(t, err, fail)
		} else {
			require.NoError(t, err)
		}
		require.NoError(t, undo())
		n := min(i+1, len(want))
		require.Equal(t, want[:n], manager.calls[:n])
		require.Equal(t, []string{"RevertLink i"}, manager.calls[n:])
	}
}

func TestResolvconfLifecycle(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "resolvconf")
	require.NoError(t, os.WriteFile(path, []byte(`#!/bin/sh
set -eu
case "$*" in
 "-a waysplice0 -m 0 -x") cat > "$0.state";;
 "-d waysplice0 -f") rm "$0.state";;
 *) exit 1;;
esac
`), 0o700))
	dns := profile.DNS{Servers: []string{"10.13.0.200", "fd13::2"}, Search: []string{"corp.example", "lab.example"}}
	undo, err := installResolvconf(t.Context(), path, "waysplice0", dns)
	require.NoError(t, err)
	data, err := os.ReadFile(path + ".state")
	require.NoError(t, err)
	require.Equal(t, "nameserver 10.13.0.200\nnameserver fd13::2\nsearch corp.example lab.example\n", string(data))
	require.NoError(t, undo())
	require.NoFileExists(t, path+".state")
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
