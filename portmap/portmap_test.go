package portmap

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func startUDPForwarder(t *testing.T, dial Dial, opts UDPOptions) (*net.UDPAddr, func()) {
	t.Helper()
	listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- ServeUDP(ctx, listener, dial, opts) }()
	return listener.LocalAddr().(*net.UDPAddr), func() {
		t.Helper()
		cancel()
		select {
		case err := <-done:
			require.ErrorIs(t, err, context.Canceled)
		case <-time.After(2 * time.Second):
			t.Fatal("UDP forwarder did not stop after cancellation")
		}
	}
}

func TestUDPClientAssociations(t *testing.T) {
	target, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	defer target.Close()
	addr, stop := startUDPForwarder(t, func(ctx context.Context) (net.Conn, error) {
		deadline, _ := ctx.Deadline()
		if remaining := time.Until(deadline); remaining <= 0 || remaining > 15*time.Second {
			t.Errorf("unexpected UDP dial deadline %v", deadline)
		}
		return (&net.Dialer{}).DialContext(ctx, "udp4", target.LocalAddr().String())
	}, UDPOptions{MaxSessions: 2, IdleTimeout: time.Second})
	defer stop()
	var clients [3]*net.UDPConn
	for i := range clients {
		clients[i], err = net.DialUDP("udp4", nil, addr)
		require.NoError(t, err)
		defer clients[i].Close()
	}
	large := bytes.Repeat([]byte{1, 2, 3, 4}, 8192)
	require.NoError(t, target.SetWriteBuffer(len(large)))
	require.NoError(t, clients[1].SetWriteBuffer(len(large)))
	var packet [udpBufferSize]byte
	exchange := func(first, second []byte) [2]netip.AddrPort {
		t.Helper()
		payloads := [2][]byte{first, second}
		var peers [2]netip.AddrPort
		for i, payload := range payloads {
			_, err := clients[i].Write(payload)
			require.NoError(t, err)
			require.NoError(t, target.SetReadDeadline(time.Now().Add(2*time.Second)))
			n, from, err := target.ReadFromUDPAddrPort(packet[:])
			require.NoError(t, err)
			require.Equal(t, payload, packet[:n])
			peers[i] = from
		}
		require.NotEqual(t, peers[0], peers[1])
		// Reverse the replies to check that each reaches its own client.
		for _, i := range []int{1, 0} {
			_, err := target.WriteToUDPAddrPort(payloads[i], peers[i])
			require.NoError(t, err)
			require.NoError(t, clients[i].SetReadDeadline(time.Now().Add(2*time.Second)))
			n, err := clients[i].Read(packet[:])
			require.NoError(t, err)
			require.Equal(t, payloads[i], packet[:n])
		}
		return peers
	}
	peers := exchange([]byte("first"), []byte("second"))
	require.Equal(t, peers, exchange([]byte{}, large))

	_, err = clients[2].Write([]byte("third"))
	require.NoError(t, err)
	require.NoError(t, target.SetReadDeadline(time.Now().Add(100*time.Millisecond)))
	_, _, err = target.ReadFrom(packet[:])
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		_, err := clients[2].Write([]byte("retry"))
		require.NoError(c, err)
		require.NoError(c, target.SetReadDeadline(time.Now().Add(50*time.Millisecond)))
		n, _, err := target.ReadFrom(packet[:])
		require.NoError(c, err)
		require.Equal(c, "retry", string(packet[:n]))
	}, 4*time.Second, 20*time.Millisecond)
}

func TestUDPIdleSessionReclamation(t *testing.T) {
	const sessions = 32
	targets := make(chan net.Conn, sessions)
	addr, stop := startUDPForwarder(t, func(context.Context) (net.Conn, error) {
		conn, target := net.Pipe()
		targets <- target
		return conn, nil
	}, UDPOptions{MaxSessions: sessions, IdleTimeout: 500 * time.Millisecond})
	defer stop()

	peers := make([]net.Conn, sessions)
	var packet [1]byte
	for i := range peers {
		client, err := net.DialUDP("udp4", nil, addr)
		require.NoError(t, err)
		defer client.Close()
		_, err = client.Write([]byte{byte(i)})
		require.NoError(t, err)
		select {
		case peers[i] = <-targets:
		case <-time.After(2 * time.Second):
			t.Fatal("missing UDP association")
		}
		defer peers[i].Close()
		require.NoError(t, peers[i].SetReadDeadline(time.Now().Add(3*time.Second)))
		_, err = io.ReadFull(peers[i], packet[:])
		require.NoError(t, err)
		require.Equal(t, byte(i), packet[0])
	}
	for _, peer := range peers {
		_, err := peer.Read(packet[:])
		require.ErrorIs(t, err, io.EOF)
	}
}

func TestUDPCancelDuringTargetWrite(t *testing.T) {
	target, reader := net.Pipe()
	defer reader.Close()
	addr, stop := startUDPForwarder(t, func(context.Context) (net.Conn, error) {
		return target, nil
	}, UDPOptions{})
	defer stop()
	client, err := net.DialUDP("udp4", nil, addr)
	require.NoError(t, err)
	defer client.Close()
	_, err = client.Write([]byte("request"))
	require.NoError(t, err)
	// Reading one byte leaves the forwarding goroutine blocked in Write.
	require.NoError(t, reader.SetReadDeadline(time.Now().Add(3*time.Second)))
	_, err = reader.Read(make([]byte, 1))
	require.NoError(t, err)
}

type interruptedListener struct {
	net.Listener
	calls    int
	retrying chan struct{}
}

func (l *interruptedListener) Accept() (net.Conn, error) {
	l.calls++
	switch l.calls {
	case 2:
		return l.Listener.Accept()
	case 3:
		close(l.retrying)
	}
	return nil, &net.DNSError{Err: "temporary listener error", IsTemporary: true}
}

func TestTCPAcceptRecoveryAndCancellation(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	l := &interruptedListener{Listener: listener, retrying: make(chan struct{})}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	target, service := net.Pipe()
	defer service.Close()
	done := make(chan error, 1)
	go func() {
		done <- ServeTCP(ctx, l, func(context.Context) (net.Conn, error) { return target, nil }, TCPOptions{})
	}()
	client, err := net.DialTimeout("tcp4", l.Addr().String(), time.Second)
	require.NoError(t, err)
	defer client.Close()
	require.NoError(t, service.SetDeadline(time.Now().Add(2*time.Second)))
	_, err = client.Write([]byte("after recovery"))
	require.NoError(t, err)
	buf := make([]byte, len("after recovery"))
	_, err = io.ReadFull(service, buf)
	require.NoError(t, err)
	require.Equal(t, "after recovery", string(buf))
	select {
	case <-l.retrying:
	case <-ctx.Done():
		t.Fatal("listener did not enter backoff")
	}
	cancel()
	select {
	case err := <-done:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(time.Second):
		t.Fatal("shutdown blocked in Accept")
	}
}

func TestTCPIdleInEitherDirection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, front := net.Pipe()
		back, target := net.Pipe()
		defer client.Close()
		defer target.Close()
		done := make(chan struct{})
		go func() { defer close(done); forwardTCP(t.Context(), front, back, time.Minute) }()
		synctest.Wait()
		for range 5 {
			time.Sleep(40 * time.Second)
			go func() { _, _ = target.Write([]byte("r")) }()
			var reply [1]byte
			_, err := io.ReadFull(client, reply[:])
			require.NoError(t, err)
		}
		time.Sleep(time.Minute)
		<-done
		_, err := client.Read(make([]byte, 1))
		require.ErrorIs(t, err, io.EOF)
	})
}

func TestTCPAdmissionDuringDial(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	calls := make(chan time.Duration, 2)
	release := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- ServeTCP(ctx, l, func(dialCtx context.Context) (net.Conn, error) {
			until, _ := dialCtx.Deadline()
			calls <- time.Until(until)
			select {
			case <-release:
			case <-dialCtx.Done():
			}
			return nil, errors.New("dial ended")
		}, TCPOptions{MaxConnections: 1})
	}()
	connect := func() net.Conn {
		t.Helper()
		c, e := net.DialTimeout("tcp4", l.Addr().String(), time.Second)
		require.NoError(t, e)
		require.NoError(t, c.SetDeadline(time.Now().Add(time.Second)))
		return c
	}
	first := connect()
	defer first.Close()
	select {
	case deadline := <-calls:
		require.Positive(t, deadline)
		require.LessOrEqual(t, deadline, 15*time.Second)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	excess := connect()
	defer excess.Close()
	var one [1]byte
	_, err = excess.Read(one[:])
	require.ErrorIs(t, err, io.EOF)
	require.Empty(t, calls)
	close(release)
	_, err = first.Read(one[:])
	require.ErrorIs(t, err, io.EOF)
	// A close may reach the client just before the worker returns its slot.
	require.Eventually(t, func() bool { c := connect(); _, _ = c.Read(one[:]); c.Close(); return len(calls) > 0 }, time.Second, time.Millisecond)
	cancel()
	require.ErrorIs(t, <-done, context.Canceled)
}
