package waysplice

import (
	"bytes"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"gopkg.d7z.net/waysplice/internal/protocol"

	"github.com/stretchr/testify/require"
)

func TestWireStreams(t *testing.T) {
	f := newFixture(t, "tcp", "tcp", "tcp")
	f.link(0, 1)
	f.link(1, 2)
	f.cfg.Members[1].Transit = true
	f.opts[1].MaxIPSize = 1280
	f.start()
	client, relay := f.nodes[0], f.nodes[1]
	require.NoError(t, client.ConnectPeerID(t.Context(), relay.ID()))
	session := client.preferredSession(relay.ID(), true)
	open := func(t *testing.T) net.Conn {
		t.Helper()
		c, err := session.open(t.Context())
		require.NoError(t, err)
		t.Cleanup(func() { c.Close() })
		require.NoError(t, c.SetDeadline(time.Now().Add(4*time.Second)))
		return c
	}
	t.Run("reject oversized headers before payload", func(t *testing.T) {
		for op, limit := range map[protocol.Op]int{
			protocol.Op_PING:          maxPingFrame,
			protocol.Op_HELLO:         protocol.MaxControlFrame,
			protocol.Op_LOOKUP:        protocol.MaxControlFrame,
			protocol.Op_CIRCUIT:       maxCircuitFrame,
			protocol.Op_CIRCUIT_PROBE: maxCircuitProbeFrame,
		} {
			c := open(t)
			_, err := c.Write(binary.BigEndian.AppendUint32([]byte{byte(op)}, uint32(limit+1)))
			require.NoError(t, err)
			_, err = c.Read(make([]byte, 1))
			require.ErrorIs(t, err, io.EOF)
		}
	})
	t.Run("unknown opcode closes only its stream", func(t *testing.T) {
		c := open(t)
		_, err := c.Write([]byte{0xff})
		require.NoError(t, err)
		_, err = c.Read(make([]byte, 1))
		require.ErrorIs(t, err, io.EOF)

		c = open(t)
		_, err = c.Write([]byte{0x01, 0, 0, 0, 3, 'p', '2', 'p'})
		require.NoError(t, err)
		response, err := io.ReadAll(c)
		require.NoError(t, err)
		require.Equal(t, []byte{0, 0, 0, 5, 0x0a, 3, 'p', '2', 'p'}, response)
	})
	t.Run("IP receive limit and stream reuse", func(t *testing.T) {
		packets := make(chan []byte, 2)
		port, err := relay.OpenIPPort(IPPortOptions{Deliver: func(_ PeerID, b []byte) { packets <- b }})
		require.NoError(t, err)
		defer port.Close()
		// The receiver decides at the header, before waiting for any payload.
		for op, limit := range map[protocol.Op]int{
			protocol.Op_IP:         relay.MaxIPSize(),
			protocol.Op_STRIPED_IP: relay.MaxIPSize() + protocol.StripeHeaderSize,
		} {
			overLimit := open(t)
			_, err = overLimit.Write(binary.BigEndian.AppendUint32([]byte{byte(op)}, uint32(limit+1)))
			require.NoError(t, err)
			_, err = overLimit.Read(make([]byte, 1))
			require.ErrorIs(t, err, io.EOF)
		}
		stats := port.Stats()
		require.EqualValues(t, 2, stats.RejectedInbound)
		require.Equal(t, ErrPacketTooLarge.Error(), stats.LastDrop)
		pong, err := session.ping(t.Context())
		require.NoError(t, err)
		require.Equal(t, stats.RejectedInbound, pong.Dropped)

		// A fresh data stream on the same session can carry multiple packets.
		const first = "450000150000000040fd65d00a0d00010a0d000261"
		const second = "450000160000000040fd65cf0a0d00010a0d00026263"
		wire, err := hex.DecodeString("05" + "00000015" + first + "00000016" + second)
		require.NoError(t, err)
		_, err = open(t).Write(wire)
		require.NoError(t, err)
		for _, want := range []string{first, second} {
			select {
			case b := <-packets:
				require.Equal(t, want, hex.EncodeToString(b))
			case <-time.After(3 * time.Second):
				t.Fatal("missing IP frame")
			}
		}
		require.EqualValues(t, 2, port.Stats().ReceivedPackets)
	})
	t.Run("circuit acknowledgement", func(t *testing.T) {
		path := appendPath(nil, []PeerID{client.ID(), relay.ID(), f.nodes[2].ID()})
		c := open(t)
		require.NoError(t, protocol.WriteFrame(c, protocol.Op_CIRCUIT, &protocol.Circuit{Path: path}))
		var ack [1]byte
		_, err := io.ReadFull(c, ack[:])
		require.NoError(t, err)
		require.Equal(t, byte(0x01), ack[0])
	})
}

func TestChaosIPPortReattachment(t *testing.T) {
	f := newFixture(t, "tcp", "tcp")
	f.start()
	a, b := f.nodes[0], f.nodes[1]
	require.NoError(t, a.ConnectPeerID(t.Context(), b.ID()))
	out, err := a.OpenIPPort(IPPortOptions{Deliver: func(PeerID, []byte) {}})
	require.NoError(t, err)

	var retained, want [][]byte
	for round, borrow := range []bool{true, false, true, false} {
		received := make(chan []byte, 1)
		in, err := b.OpenIPPort(IPPortOptions{
			BorrowReceiveBuffer: borrow,
			Deliver: func(_ PeerID, data []byte) {
				if borrow {
					data = bytes.Clone(data)
				}
				received <- data
			},
		})
		require.NoError(t, err)
		// The last buffer fits the next receiver's first frame on this stream.
		for _, size := range []int{maxReusableIPSize, 56, maxReusableIPSize + 1, maxReusableIPSize} {
			pkt := testIPv4(f.ips[0], f.ips[1], strings.Repeat(string(rune('A'+round)), size-20))
			want = append(want, bytes.Clone(pkt))
			require.NoError(t, out.WriteIP(b.ID(), pkt))
			clear(pkt)
			select {
			case data := <-received:
				retained = append(retained, data)
			case <-time.After(3 * time.Second):
				t.Fatal("delivery stalled after port reattachment")
			}
		}
		in.Close()
	}
	require.Equal(t, want, retained)
}

type shortIPStream struct {
	net.Conn
	frame []byte
}

func (s *shortIPStream) Write(data []byte) (int, error) {
	s.frame = bytes.Clone(data)
	return len(data) - 1, nil
}

func TestIPStreamShortWriteRecovery(t *testing.T) {
	f := newFixture(t, "tcp", "tcp")
	f.start()
	a, b := f.nodes[0], f.nodes[1]
	require.NoError(t, a.ConnectPeerID(t.Context(), b.ID()))
	s := a.preferredSession(b.ID(), false)
	local, remote := net.Pipe()
	defer remote.Close()
	require.NoError(t, remote.SetReadDeadline(time.Now().Add(3*time.Second)))
	broken := &shortIPStream{Conn: local}
	s.ipStream = broken
	results := make(chan error, 1)
	result := func() error {
		t.Helper()
		select {
		case err := <-results:
			return err
		case <-time.After(3 * time.Second):
			t.Fatal("missing transmit result")
			return nil
		}
	}
	out, err := a.OpenIPPort(IPPortOptions{
		Deliver:         func(PeerID, []byte) {},
		ObserveTransmit: func(r TransmitResult) { results <- r.Err },
	})
	require.NoError(t, err)
	received := make(chan []byte, 1)
	_, err = b.OpenIPPort(IPPortOptions{Deliver: func(_ PeerID, data []byte) { received <- data }})
	require.NoError(t, err)
	pkt := testIPv4(f.ips[0], f.ips[1], "complete frame")
	require.NoError(t, out.WriteIP(b.ID(), pkt))
	require.ErrorIs(t, result(), io.ErrShortWrite)
	require.Equal(t, append(binary.BigEndian.AppendUint32(nil, uint32(len(pkt))), pkt...), broken.frame)
	_, err = remote.Read(make([]byte, 1))
	require.ErrorIs(t, err, io.EOF)
	require.NoError(t, out.WriteIP(b.ID(), pkt))
	require.NoError(t, result())
	require.EqualValues(t, len(pkt), out.Stats().SentBytes)
	select {
	case got := <-received:
		require.Equal(t, pkt, got)
	case <-time.After(3 * time.Second):
		t.Fatal("new data stream did not deliver the packet")
	}
}

func TestQUICStreamCloseDuringWrite(t *testing.T) {
	f := newFixture(t, "udp", "udp")
	f.start()
	a, b := f.nodes[0], f.nodes[1]
	require.NoError(t, a.ConnectPeerID(t.Context(), b.ID()))
	s := a.preferredSession(b.ID(), true)

	received, resume := make(chan struct{}), make(chan struct{})
	defer close(resume)
	pause := sync.OnceFunc(func() {
		close(received)
		<-resume
	})
	_, err := b.OpenIPPort(IPPortOptions{Deliver: func(PeerID, []byte) { pause() }})
	require.NoError(t, err)
	c, err := s.open(t.Context())
	require.NoError(t, err)
	// The receiver stops reading after the first frame of this single write.
	// The remaining bytes exceed the initial QUIC stream window.
	var frame bytes.Buffer
	require.NoError(t, protocol.WriteFrame(&frame, 0, protocol.Raw(testIPv4(a.Addresses().IPv4, b.Addresses().IPv4, "state"))))
	batch := append([]byte{byte(protocol.Op_IP)}, bytes.Repeat(frame.Bytes(), (1<<20)/frame.Len())...)
	written := make(chan error, 1)
	go func() {
		_, err := c.Write(batch)
		written <- err
	}()
	select {
	case <-received:
	case <-time.After(3 * time.Second):
		t.Fatal("peer did not receive the first frame")
	}
	require.NoError(t, c.Close())
	select {
	case err := <-written:
		require.Error(t, err)
	case <-time.After(time.Second):
		t.Fatal("stream close left the writer blocked")
	}

	// A sibling stream on the same connection delivers its final response and FIN.
	payload := []byte("still connected")
	ping, err := s.openRequest(t.Context(), protocol.Op_PING, protocol.Raw(payload))
	require.NoError(t, err)
	defer ping.Close()
	reply, err := protocol.ReadFrame(ping, maxPingFrame+pongOverhead)
	require.NoError(t, err)
	var pong protocol.Pong
	require.NoError(t, pong.UnmarshalVT(reply))
	require.Equal(t, payload, pong.Nonce)
	require.Positive(t, pong.Packets)
	_, err = ping.Read(make([]byte, 1))
	require.ErrorIs(t, err, io.EOF)
}

func TestPongFrameBudget(t *testing.T) {
	const maxCounter = ^uint64(0)
	pong := protocol.Pong{
		Packets: maxCounter, BytesReceived: maxCounter,
		Dropped: maxCounter, ReorderTimeouts: maxCounter, Preferred: true, StreamProbe: protocol.Pong_REQUESTED,
	}
	for _, size := range []int{maxPingFrame, streamProbeSize} {
		pong.Nonce = make([]byte, size)
		require.LessOrEqual(t, pong.SizeVT(), size+pongOverhead)
	}
}

func TestHelloWithExtension(t *testing.T) {
	// Sequence comes first, with an unknown field between the address and port.
	body, err := hex.DecodeString("280730011204c0000201782a1892212202fbff")
	require.NoError(t, err)
	got, ok := parseHello(body)
	require.True(t, ok)
	require.Equal(t, hello{
		Sequence: 7, SeenRevision: 1, Observed: netip.MustParseAddrPort("192.0.2.1:4242"), Record: []byte{0xfb, 0xff},
	}, got)
}

func TestCircuitPathEncoding(t *testing.T) {
	path := make([]PeerID, maxCircuitNodes+1)
	for i := range path {
		path[i][0] = byte(i + 1)
	}
	full := appendPath(nil, path[:maxCircuitNodes])
	require.Equal(t, path[:maxCircuitNodes], parsePath(full))
	require.Nil(t, parsePath(full[:len(full)-1]))
	for _, invalid := range [][]PeerID{nil, {{}}, {{1}, {1}}, path} {
		require.Nil(t, parsePath(appendPath(nil, invalid)))
	}
}

func TestLookupFrameCapacity(t *testing.T) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(t, err)
	leaf := &x509.Certificate{PublicKey: key.Public()}
	target := netip.MustParseAddr("2001:db8::1")
	providers := make([]uint32, maxLookupAnswers)
	for i := range providers {
		providers[i] = 0x0a0d0001 + uint32(i)
	}
	q := protocol.Query{Id: make([]byte, queryIDSize), Expires: time.Now().UnixNano(), Kind: protocol.Query_IPV6, Target: target.AsSlice(), RecheckIpv4: providers}
	body, err := q.MarshalVT()
	require.NoError(t, err)
	visited := make([]PeerID, maxCircuitNodes-1)
	for i := range visited {
		visited[i][0] = byte(i + 2)
	}
	m := protocol.Lookup{
		Query:       body,
		BudgetNanos: int64(queryLifetime),
		Visited:     appendPath(nil, visited),
		Origin:      make([]byte, introductionLimit(leaf)),
		Signature:   make([]byte, mldsa.MLDSA87().SignatureSize()),
	}
	var frame bytes.Buffer
	require.NoError(t, protocol.WriteFrame(&frame, protocol.Op_LOOKUP, &m))
	require.Equal(t, []byte{byte(protocol.Op_LOOKUP)}, frame.Next(1))
	wire, err := protocol.ReadFrame(&frame, protocol.MaxControlFrame)
	require.NoError(t, err)
	require.Len(t, wire, protocol.MaxControlFrame)
	got, ok := parseLookupQuery(wire)
	require.True(t, ok)
	require.Equal(t, visited, got.Visited)
	require.Equal(t, target, got.IP)
	require.Equal(t, providers, got.recheckIPv4)
	m.Origin = append(m.Origin, 0)
	require.ErrorIs(t, protocol.WriteFrame(&frame, protocol.Op_LOOKUP, &m), protocol.ErrFrameTooLarge)
	require.Zero(t, frame.Len())
	q.RecheckIpv4 = append(q.RecheckIpv4, 0x0a0d00fe)
	m.Query, err = q.MarshalVT()
	require.NoError(t, err)
	m.Origin = []byte{1}
	oversized, err := m.MarshalVT()
	require.NoError(t, err)
	_, ok = parseLookupQuery(oversized)
	require.False(t, ok)
}

func FuzzControlFrames(f *testing.F) {
	h, err := (hello{Observed: netip.MustParseAddrPort("[2001:db8::1]:443"), Sequence: 1}).message().MarshalVT()
	require.NoError(f, err)
	f.Add(h)
	f.Add([]byte{0x28, 1, 0x22, 0})
	body, err := (&protocol.Query{Id: make([]byte, queryIDSize), Kind: protocol.Query_IPV4, Target: []byte{10, 13, 0, 1}, Expires: 2}).MarshalVT()
	require.NoError(f, err)
	wire, err := (&protocol.Lookup{Query: body, Visited: appendPath(nil, []PeerID{{1}}), Signature: []byte{1}, Origin: []byte{2}, BudgetNanos: 1}).MarshalVT()
	require.NoError(f, err)
	f.Add(wire)
	f.Add(appendPath(nil, []PeerID{{1}, {2}, {3}}))
	f.Fuzz(func(t *testing.T, b []byte) {
		if a, ok := parseHello(b); ok {
			encoded, err := a.message().MarshalVT()
			require.NoError(t, err)
			decoded, ok := parseHello(encoded)
			require.True(t, ok)
			require.Equal(t, a.Observed, decoded.Observed)
			require.Equal(t, a.SeenRevision, decoded.SeenRevision)
			require.Equal(t, a.Sequence, decoded.Sequence)
			require.True(t, bytes.Equal(a.Record, decoded.Record))
		}
		if q, ok := parseLookupQuery(b); ok {
			encoded, err := q.wire.MarshalVT()
			require.NoError(t, err)
			var decoded protocol.Lookup
			require.NoError(t, decoded.UnmarshalVT(encoded))
			require.Equal(t, q.wire.Query, decoded.Query)
			require.Equal(t, q.wire.Signature, decoded.Signature)
			require.Equal(t, appendPath(nil, q.Visited), decoded.Visited)
		}
		if path := parsePath(b); path != nil {
			require.Equal(t, b, appendPath(nil, path))
		}
	})
}

func BenchmarkHello(b *testing.B) {
	f := newFixture(b, "", "")
	f.start()
	n := f.nodes[0]
	cred := n.cred.Load()
	s := &session{n: n, peer: f.nodes[1].id, localNode: cred.nodeChain, localGrant: cred.grantChain}
	initial := n.newHello(s)
	require.NotEmpty(b, initial.Record)
	ack := hello{SeenRevision: 1, Sequence: 2}
	observed := ack
	observed.Observed = netip.MustParseAddrPort("192.0.2.1:45678")
	for name, a := range map[string]hello{"initial": initial, "ack": ack, "observation": observed} {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if err := protocol.WriteFrame(io.Discard, protocol.Op_HELLO, a.message()); err != nil {
					b.Fatal(err)
				}
			}
			b.ReportMetric(float64(1+protocol.HeaderSize+a.message().SizeVT()), "wire-B")
		})
	}
}
