//go:build (linux && !android) || windows

package platform

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/client/internal/i18n"
	"gopkg.d7z.net/waysplice/client/internal/profile"
	"gopkg.d7z.net/waysplice/examples/demo"
	"gopkg.d7z.net/waysplice/service"
	"gopkg.d7z.net/waysplice/waysplicegvisor"

	"github.com/stretchr/testify/require"
)

func TestForwardSession(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	opts, err := demo.NodeOptions(demo.NewHost(1), demo.NewHost(2))
	require.NoError(t, err)
	transport, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	opts[1].Transport.TCP4 = transport
	peer, err := waysplice.New(ctx, opts[1])
	require.NoError(t, err)
	defer peer.Close()
	remote, err := waysplicegvisor.NewNetwork(peer, waysplicegvisor.Options{}, waysplice.RouteTable{})
	require.NoError(t, err)
	defer remote.Close()
	require.NoError(t, peer.Start())
	config := fmt.Sprintf("transport: {listen: {}}\nstatic_peers: ['tcp://%s']\nroutes: {accept: [{prefix: 0.0.0.0/0}]}\n", transport.Addr())
	rec := profile.Record{Profile: *deploymentFixture(t, opts[0].Auth, service.ModeForward, config), DNS: profile.ParseDNS("10.13.0.200", "corp.example")}
	// Exercise receive and publish paths through the same session and physical peer.
	hostTCP, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer hostTCP.Close()
	hostUDP, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer hostUDP.Close()
	meshTCP, err := remote.ListenTCP(netip.MustParseAddrPort("[fd13::2]:80"))
	require.NoError(t, err)
	defer meshTCP.Close()
	meshUDP, err := remote.ListenUDP(netip.MustParseAddrPort("10.13.0.2:53"))
	require.NoError(t, err)
	defer meshUDP.Close()
	for _, l := range []net.Listener{hostTCP, meshTCP} {
		go func() {
			c, e := l.Accept()
			if e == nil {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}
		}()
	}
	for _, pc := range []net.PacketConn{hostUDP, meshUDP} {
		go func() {
			var buf [64]byte
			n, from, e := pc.ReadFrom(buf[:])
			if e == nil {
				_, _ = pc.WriteTo(buf[:n], from)
			}
		}()
	}
	rec.Profile.Forwards = []service.ForwardRule{
		{Direction: "host_to_mesh", Protocol: "tcp", Listen: "127.0.0.1:0", Target: "[fd13::2]:80"},
		{Direction: "host_to_mesh", Protocol: "udp", Listen: "127.0.0.1:0", Target: "10.13.0.2:53"},
		{Direction: "mesh_to_host", Protocol: "tcp", Listen: "10.13.0.1:0", Target: hostTCP.Addr().String()},
		{Direction: "mesh_to_host", Protocol: "udp", Listen: "[fd13::1]:0", Target: hostUDP.LocalAddr().String()},
	}
	events := make(chan Update, 1)
	done := make(chan error, 1)
	commands := make(chan Command)
	go func() {
		done <- Run(ctx, rec, commands, func(u Update) {
			if u.State == Online {
				select {
				case events <- u:
				default:
				}
			}
		})
	}()
	var update Update
	select {
	case update = <-events:
	case err = <-done:
		t.Fatalf("forward startup: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	require.Len(t, update.Result.Snapshot.Forwards, 4)
	for _, f := range update.Result.Snapshot.Forwards {
		require.NotZero(t, f.Listen.Port())
		dial := (&net.Dialer{}).DialContext
		if f.Direction == "mesh_to_host" {
			dial = remote.DialContext
		}
		conn, err := dial(ctx, f.Protocol, f.Listen.String())
		require.NoError(t, err)
		defer conn.Close()
		require.NoError(t, conn.SetDeadline(time.Now().Add(4*time.Second)))
		want := []byte(f.Direction + f.Protocol)
		_, err = conn.Write(want)
		require.NoError(t, err)
		buf := make([]byte, len(want))
		_, err = io.ReadFull(conn, buf)
		require.NoError(t, err, "%v", f)
		require.Equal(t, want, buf)
	}
	close(commands)
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}

func TestChaosForwardBindRollback(t *testing.T) {
	occupied, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer occupied.Close()
	p := testProfile(t)
	p.Mode = service.ModeForward
	rec := profile.Record{Profile: *p}
	for range 4 {
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		require.NoError(t, err)
		address := l.Addr().String()
		require.NoError(t, l.Close())
		rec.Profile.Forwards = []service.ForwardRule{
			{Direction: "host_to_mesh", Protocol: "tcp", Listen: address, Target: "10.13.0.1:80"},
			{Direction: "host_to_mesh", Protocol: "tcp", Listen: occupied.Addr().String(), Target: "10.13.0.1:81"},
		}
		err = Run(t.Context(), rec, nil, func(Update) {})
		require.ErrorContains(t, err, occupied.Addr().String())
		rec.Profile.Forwards = rec.Profile.Forwards[:1]
		commands := make(chan Command)
		require.NoError(t, Run(t.Context(), rec, commands, func(u Update) {
			if u.Result.Snapshot.Node.Started {
				close(commands)
			}
		}))
	}
}

func TestHelperRejectsForwardSession(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	done := make(chan error, 1)
	go func() { done <- ServeVPN(t.Context(), server) }()
	p := testProfile(t)
	p.Mode = service.ModeForward
	require.NoError(t, send(client, Request{Profile: p}))
	var out Result
	require.NoError(t, receive(client, &out))
	require.ErrorIs(t, <-done, i18n.Problem{Code: "error.modeMismatch"})
	require.Equal(t, &i18n.Problem{Code: "error.modeMismatch"}, out.Error)
}
