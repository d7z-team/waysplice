package portmap

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestProxyHeaders(t *testing.T) {
	const signature = "0d0a0d0a000d0a515549540a21"
	for _, tc := range []struct {
		src, dst, text, stream, datagram, addresses string
	}{
		{
			"[::ffff:192.0.2.1]:12345", "198.51.100.2:443",
			"PROXY TCP4 192.0.2.1 198.51.100.2 12345 443\r\n",
			"11000c", "12000c", "c0000201c6336402303901bb",
		},
		{
			"[2001:db8::1]:12345", "[2001:db8::2]:443",
			"PROXY TCP6 2001:db8::1 2001:db8::2 12345 443\r\n",
			"210024", "220024", "20010db800000000000000000000000120010db8000000000000000000000002303901bb",
		},
	} {
		src, dst := netip.MustParseAddrPort(tc.src), netip.MustParseAddrPort(tc.dst)
		require.Equal(t, tc.text, string(ProxyV1.appendHeader(nil, proxyStream, src, dst)))
		require.Equal(t, signature+tc.stream+tc.addresses, hex.EncodeToString(ProxyV2.appendHeader(nil, proxyStream, src, dst)))
		require.Equal(t, signature+tc.datagram+tc.addresses, hex.EncodeToString(ProxyV2.appendHeader(nil, proxyDatagram, src, dst)))
	}
}

func TestProxyListenerValidation(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	require.ErrorContains(t, ServeTCP(ctx, tcp, nil, TCPOptions{ProxyProtocol: "v3"}), "v1 or v2")
	require.ErrorContains(t, ServeUDP(ctx, listenUDP4(t), nil, UDPOptions{ProxyProtocol: ProxyV1}), "must be v2")

	wildcard, err := net.ListenPacket("udp4", "0.0.0.0:0")
	require.NoError(t, err)
	require.ErrorContains(t, ServeUDP(ctx, wildcard, nil, UDPOptions{ProxyProtocol: ProxyV2}), "specific listener IP")
}

func TestTCPProxyServerFirst(t *testing.T) {
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	defer listener.Close()
	client, err := net.DialTCP("tcp4", nil, listener.Addr().(*net.TCPAddr))
	require.NoError(t, err)
	defer client.Close()
	front, err := listener.AcceptTCP()
	require.NoError(t, err)
	target, err := net.DialTCP("tcp4", nil, listener.Addr().(*net.TCPAddr))
	require.NoError(t, err)
	backend, err := listener.AcceptTCP()
	require.NoError(t, err)
	defer backend.Close()
	deadline := time.Now().Add(3 * time.Second)
	require.NoError(t, client.SetDeadline(deadline))
	require.NoError(t, backend.SetDeadline(deadline))
	go forwardTCP(t.Context(), front, target, TCPOptions{IdleTimeout: time.Minute, ProxyProtocol: ProxyV2})

	var header [28]byte
	_, err = io.ReadFull(backend, header[:])
	require.NoError(t, err)
	require.Equal(t, byte(0x11), header[13])
	require.Equal(t, client.LocalAddr().(*net.TCPAddr).AddrPort().Port(), binary.BigEndian.Uint16(header[24:]))
	require.Equal(t, client.RemoteAddr().(*net.TCPAddr).AddrPort().Port(), binary.BigEndian.Uint16(header[26:]))
	_, err = backend.Write([]byte("ready"))
	require.NoError(t, err)
	var greeting [5]byte
	_, err = io.ReadFull(client, greeting[:])
	require.NoError(t, err)
	require.Equal(t, "ready", string(greeting[:]))

	const data = "PROXY UNKNOWN\r\napplication bytes"
	_, err = io.WriteString(client, data)
	require.NoError(t, err)
	require.NoError(t, client.CloseWrite())
	got, err := io.ReadAll(backend)
	require.NoError(t, err)
	require.Equal(t, data, string(got))
	_, err = backend.Write([]byte("done"))
	require.NoError(t, err)
	require.NoError(t, backend.CloseWrite())
	got, err = io.ReadAll(client)
	require.NoError(t, err)
	require.Equal(t, "done", string(got))
}

func TestTCPProxyCancelDuringHeader(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	target, backend := net.Pipe()
	defer backend.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- ServeTCP(ctx, listener, func(context.Context) (net.Conn, error) { return target, nil }, TCPOptions{ProxyProtocol: ProxyV1})
	}()
	client, err := net.DialTimeout("tcp4", listener.Addr().String(), time.Second)
	require.NoError(t, err)
	defer client.Close()
	require.NoError(t, backend.SetReadDeadline(time.Now().Add(2*time.Second)))
	var first [1]byte
	_, err = backend.Read(first[:])
	require.NoError(t, err)
	require.Equal(t, byte('P'), first[0])
	cancel()
	select {
	case err := <-done:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(2 * time.Second):
		t.Fatal("blocked writing the PROXY header")
	}
}

func TestChaosUDPProxyAssociations(t *testing.T) {
	const count = 4
	target := listenUDP4(t)
	failed := make(chan struct{})
	clients := startUDPForwarder(t, count, func(ctx context.Context) (net.Conn, error) {
		select {
		case <-failed:
			return (&net.Dialer{}).DialContext(ctx, "udp4", target.LocalAddr().String())
		default:
			close(failed)
			return nil, errors.New("backend unavailable")
		}
	}, UDPOptions{ProxyProtocol: ProxyV2})
	_, err := clients[0].Write([]byte("first dial fails"))
	require.NoError(t, err)
	select {
	case <-failed:
	case <-time.After(2 * time.Second):
		t.Fatal("missing initial UDP dial")
	}
	var peers [count]netip.AddrPort
	listenPort := clients[0].RemoteAddr().(*net.UDPAddr).AddrPort().Port()
	rng := rand.New(rand.NewPCG(123, 456))
	for round := range 6 {
		var buf [256]byte
		for _, i := range rng.Perm(count) {
			request := bytes.Repeat([]byte{byte(i), byte(round)}, round*7)
			_, err := clients[i].Write(request)
			require.NoError(t, err)
			require.NoError(t, target.SetReadDeadline(time.Now().Add(2*time.Second)))
			n, from, err := target.ReadFromUDPAddrPort(buf[:])
			require.NoError(t, err)
			require.Equal(t, 28+len(request), n)
			require.Equal(t, byte(0x12), buf[13])
			require.Equal(t, clients[i].LocalAddr().(*net.UDPAddr).AddrPort().Port(), binary.BigEndian.Uint16(buf[24:]))
			require.Equal(t, listenPort, binary.BigEndian.Uint16(buf[26:]))
			require.Equal(t, request, buf[28:n])
			if round == 0 {
				peers[i] = from
			} else {
				require.Equal(t, peers[i], from)
			}
		}
		for _, i := range rng.Perm(count) {
			_, err := target.WriteToUDPAddrPort([]byte{byte(i), byte(round)}, peers[i])
			require.NoError(t, err)
		}
		for i, client := range clients {
			require.NoError(t, client.SetReadDeadline(time.Now().Add(2*time.Second)))
			n, err := client.Read(buf[:])
			require.NoError(t, err)
			require.Equal(t, []byte{byte(i), byte(round)}, buf[:n])
		}
	}
}

func TestUDPProxyPayloadLimit(t *testing.T) {
	target := listenUDP4(t)
	require.NoError(t, target.SetReadBuffer(2*udpBufferSize))
	clients := startUDPForwarder(t, 2, func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "udp4", target.LocalAddr().String())
	}, UDPOptions{ProxyProtocol: ProxyV2, MaxSessions: 1})
	for _, c := range clients {
		require.NoError(t, c.SetWriteBuffer(udpBufferSize))
	}
	const limit = 65507 - 28
	request := bytes.Repeat([]byte{0x42}, limit+1)
	// An oversized first request must leave the single slot available.
	other, client := clients[0], clients[1]
	_, err := other.Write(request)
	require.NoError(t, err)
	_, err = client.Write(request[:limit])
	require.NoError(t, err)
	require.NoError(t, target.SetReadDeadline(time.Now().Add(3*time.Second)))
	var packet [udpBufferSize]byte
	n, peer, err := target.ReadFromUDPAddrPort(packet[:])
	require.NoError(t, err)
	require.Equal(t, 65507, n)
	require.Equal(t, request[:limit], packet[28:n])

	_, err = client.Write(request)
	require.NoError(t, err)
	_, err = client.Write([]byte("next"))
	require.NoError(t, err)
	n, from, err := target.ReadFromUDPAddrPort(packet[:])
	require.NoError(t, err)
	require.Equal(t, peer, from)
	require.Equal(t, 28+len("next"), n)
	require.Equal(t, "next", string(packet[28:n]))
}

func BenchmarkProxyHeader(b *testing.B) {
	for _, v := range []ProxyProtocol{ProxyV1, ProxyV2} {
		b.Run(string(v), func(b *testing.B) {
			src := netip.MustParseAddrPort("[2001:db8::1]:52000")
			dst := netip.MustParseAddrPort("[2001:db8::2]:443")
			buf := make([]byte, 0, proxyV1MaxHeader)
			b.ReportAllocs()
			for b.Loop() {
				buf = v.appendHeader(buf[:0], proxyStream, src, dst)
			}
		})
	}
}
