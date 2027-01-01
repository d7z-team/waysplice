//go:build (linux && !android) || windows || (darwin && !ios)

package platform

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/client/internal/profile"
	"gopkg.d7z.net/waysplice/examples/demo"
	"gopkg.d7z.net/waysplice/firewall"
	"gopkg.d7z.net/waysplice/portmap"
	"gopkg.d7z.net/waysplice/service"
	"gopkg.d7z.net/waysplice/waysplicegvisor"

	"github.com/stretchr/testify/require"
)

func TestForwardSession(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	observer := demo.NewHost(1)
	observer.TopologyRead = true
	observer.AnycastIPs = []netip.Addr{netip.MustParseAddr("10.13.0.200")}
	opts, err := demo.NodeOptions(observer, demo.NewHost(2))
	require.NoError(t, err)
	transport, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	opts[1].Transport.TCP4 = transport
	opts[1].Topology.Automatic = true
	opts[1].Firewall.Inbound = []firewall.Rule{{Proto: "tcp", Port: "80", Peer: "any"}, {Proto: "udp", Port: "53", Peer: "any"}}
	peer, err := waysplice.New(ctx, opts[1])
	require.NoError(t, err)
	defer peer.Close()
	remote, err := waysplicegvisor.NewNetwork(peer, waysplicegvisor.Options{}, waysplice.RouteTable{})
	require.NoError(t, err)
	defer remote.Close()
	require.NoError(t, peer.Start())
	config := fmt.Sprintf(`firewall:
  inbound:
    - {proto: tcp, port: any, peer: any}
    - {proto: udp, port: any, peer: any}
transport: {listen: {}}
static_peers: ['tcp://%s']
anycast_ips: [10.13.0.200]
routes: {accept: [{prefix: 0.0.0.0/0}]}
`, transport.Addr())
	rec := profile.Record{Profile: *deploymentFixture(t, opts[0].Auth, service.ModeForward, config), DNS: profile.DNS{Servers: []string{"10.13.0.200"}, Search: []string{"corp.example"}}}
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
			var buf [128]byte
			for {
				n, from, e := pc.ReadFrom(buf[:])
				if e != nil {
					return
				}
				_, _ = pc.WriteTo(buf[:n], from)
			}
		}()
	}
	rec.Profile.Forwards = []service.ForwardRule{
		{Direction: "host_to_mesh", Protocol: "tcp", Listen: "127.0.0.1:0", Target: "[fd13::2]:80"},
		{Direction: "host_to_mesh", Protocol: "udp", Listen: "127.0.0.1:0", Target: "10.13.0.2:53"},
		{Direction: "mesh_to_host", Protocol: "tcp", Listen: "10.13.0.200:0", Target: hostTCP.Addr().String(), ProxyProtocol: "v1"},
		{Direction: "mesh_to_host", Protocol: "udp", Listen: ":5353", Target: hostUDP.LocalAddr().String(), ProxyProtocol: "v2"},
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
	require.Len(t, update.Result.Snapshot.Forwards, 5)
	type reply struct {
		result Result
		err    error
	}
	query := make(chan reply, 1)
	commands <- Command{Request: Request{Topology: QueryTopology}, Reply: func(r Result, err error) {
		query <- reply{r, err}
	}}
	select {
	case got := <-query:
		require.NoError(t, got.err)
		require.NotNil(t, got.result.Topology)
		require.Len(t, got.result.Topology.Reports, 2)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	for _, f := range update.Result.Snapshot.Forwards {
		require.NotZero(t, f.Listen.Port())
		dial := (&net.Dialer{}).DialContext
		if f.Direction == service.ForwardMeshToHost {
			dial = remote.DialContext
		}
		conn, err := dial(ctx, f.Protocol, f.Listen.String())
		require.NoError(t, err)
		defer conn.Close()
		require.NoError(t, conn.SetDeadline(time.Now().Add(4*time.Second)))
		payload := []byte(f.Direction + f.Protocol)
		_, err = conn.Write(payload)
		require.NoError(t, err)

		if f.Protocol == "tcp" {
			want := payload
			if f.Direction == service.ForwardMeshToHost {
				require.Equal(t, portmap.ProxyV1, f.ProxyProtocol)
				src := conn.LocalAddr().(*net.TCPAddr)
				want = fmt.Appendf(nil, "PROXY TCP4 10.13.0.2 10.13.0.200 %d %d\r\n%s", src.Port, f.Listen.Port(), payload)
			}
			reply := make([]byte, len(want))
			_, err = io.ReadFull(conn, reply)
			require.NoError(t, err, "%v", f)
			require.Equal(t, want, reply)
			continue
		}

		var buf [128]byte
		n, err := conn.Read(buf[:])
		require.NoError(t, err, "%v", f)
		reply := buf[:n]
		if f.Direction == service.ForwardMeshToHost {
			require.Equal(t, portmap.ProxyV2, f.ProxyProtocol)
			src := conn.LocalAddr().(*net.UDPAddr).AddrPort()
			ips := append(src.Addr().Unmap().AsSlice(), f.Listen.Addr().AsSlice()...)
			require.Len(t, reply, 16+len(ips)+4+len(payload))
			require.Equal(t, ips, reply[16:16+len(ips)])
			ports := reply[16+len(ips):]
			require.Equal(t, src.Port(), binary.BigEndian.Uint16(ports))
			require.Equal(t, f.Listen.Port(), binary.BigEndian.Uint16(ports[2:]))
			reply = ports[4:]
		}
		require.Equal(t, payload, reply)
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
