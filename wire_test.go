package waysplice

import (
	"bytes"
	"crypto/mldsa"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestControlFrameBudget(t *testing.T) {
	for _, delta := range []int{-1, 0, 1} {
		var wire bytes.Buffer
		payload := bytes.Repeat([]byte{42}, maxControlFrame+delta)
		require.NoError(t, writeFrame(&wire, payload))
		got, err := readFrame(&wire, maxControlFrame)
		if delta > 0 {
			require.ErrorIs(t, err, errFrameTooLarge)
			require.Equal(t, len(payload), wire.Len())
		} else {
			require.NoError(t, err)
			require.Equal(t, payload, got)
		}
	}
}

func TestWireStreams(t *testing.T) {
	require.Equal(t, []byte{1, 2, 3, 4, 5, 6}, []byte{
		opPing, opHello, opLookup, opCircuit, opIP, opCircuitProbe,
	})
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
		for op, limit := range map[byte]int{opPing: 32, opHello: maxControlFrame, opLookup: maxControlFrame, opCircuit: maxPathBytes, opCircuitProbe: circuitProbeSize} {
			c := open(t)
			_, err := c.Write(binary.BigEndian.AppendUint32([]byte{op}, uint32(limit+1)))
			require.NoError(t, err)
			_, err = c.Read(make([]byte, 1))
			require.ErrorIs(t, err, io.EOF)
		}
	})
	t.Run("ping", func(t *testing.T) {
		c := open(t)
		_, err := c.Write([]byte{0x01, 0, 0, 0, 3, 'p', '2', 'p'})
		require.NoError(t, err)
		response, err := io.ReadAll(c)
		require.NoError(t, err)
		require.Equal(t, []byte{0, 0, 0, 3, 'p', '2', 'p'}, response)
	})
	t.Run("IP receive limit and stream reuse", func(t *testing.T) {
		packets := make(chan []byte, 2)
		port, err := relay.OpenIPPort(IPPortOptions{Deliver: func(_ PeerID, b []byte) { packets <- b }})
		require.NoError(t, err)
		defer port.Close()
		// The receiver decides at the header, before waiting for any payload.
		overLimit := open(t)
		_, err = overLimit.Write(binary.BigEndian.AppendUint32([]byte{opIP}, uint32(relay.MaxIPSize()+1)))
		require.NoError(t, err)
		_, err = overLimit.Read(make([]byte, 1))
		require.ErrorIs(t, err, io.EOF)
		stats := port.Stats()
		require.EqualValues(t, 1, stats.RejectedInbound)
		require.Equal(t, ErrPacketTooLarge.Error(), stats.LastDrop)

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
		_, err := c.Write([]byte{opCircuit})
		require.NoError(t, err)
		require.NoError(t, writeFrame(c, path))
		var ack [1]byte
		_, err = io.ReadFull(c, ack[:])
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
	require.NoError(t, writeFrame(&frame, testIPv4(a.Addresses().IPv4, b.Addresses().IPv4, "state")))
	batch := append([]byte{opIP}, bytes.Repeat(frame.Bytes(), (1<<20)/frame.Len())...)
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
	ping, err := s.openRequest(t.Context(), opPing, payload)
	require.NoError(t, err)
	defer ping.Close()
	reply, err := io.ReadAll(ping)
	require.NoError(t, err)
	require.Equal(t, append(binary.BigEndian.AppendUint32(nil, uint32(len(payload))), payload...), reply)
}

func TestWireEncoding(t *testing.T) {
	ep := Endpoint{"udp", netip.MustParseAddrPort("[2001:db8::1]:4242")}
	intro := introduction{Instance: InstanceID{1}, Endpoints: []Endpoint{ep}, RoutedPrefixes: []netip.Prefix{netip.MustParsePrefix("172.16.1.0/24")}, Expires: time.Date(2026, 1, 2, 3, 4, 5, 123456789, time.UTC)}
	data, err := json.Marshal(intro)
	require.NoError(t, err)
	const want = `{"instance":"01000000000000000000000000000000","endpoints":[{"network":"udp","address":"[2001:db8::1]:4242"}],"routedPrefixes":["172.16.1.0/24"],"expires":"2026-01-02T03:04:05.123456789Z"}`
	if string(data) != want {
		t.Fatalf("unexpected canonical introduction: %s", data)
	}
	for _, a := range []advert{{}, {Observed: ep.Address, Record: signedIntroduction{0xfb, 0xff}, Seen: 1}, {Observed: netip.MustParseAddrPort("192.0.2.1:53")}} {
		b := a.frame()
		if a.Observed == ep.Address {
			require.Equal(t, "00000000000000010620010db80000000000000000000000011092fbff", hex.EncodeToString(b))
		}
		got, ok := parseAdvert(b)
		require.True(t, ok)
		require.Equal(t, a, got)
		for i := range len(b) - len(a.Record) {
			_, ok = parseAdvert(b[:i])
			require.False(t, ok)
		}
	}
	_, ok := parseAdvert((advert{Observed: netip.MustParseAddrPort("192.0.2.1:0")}).frame())
	require.False(t, ok)
	id := PeerID{1}
	for _, tc := range []struct {
		ip        netip.Addr
		target    *PeerID
		route     bool
		kind, dst string
	}{
		{netip.MustParseAddr("10.13.0.1"), nil, false, "01", "0a0d0001"},
		{netip.MustParseAddr("2001:db8::1"), nil, false, "02", "20010db8000000000000000000000001"},
		{netip.Addr{}, &id, false, "03", id.String()},
		{netip.Addr{}, &id, true, "04", id.String()},
	} {
		q := query{ID: [16]byte{1}, IP: tc.ip, Target: tc.target, Route: tc.route, Expires: 2, Budget: 3, Origin: []byte{0xfa}, Signature: []byte{0xfb, 0xfc}, Visited: []PeerID{{2}}}
		data := q.frame()
		require.Equal(t, tc.kind+"01"+strings.Repeat("00", 15)+"00000000000000020000000000000003"+tc.dst+"01"+q.Visited[0].String()+"0002fbfcfa", hex.EncodeToString(data))
		got, ok := parseQuery(data)
		require.True(t, ok)
		require.Equal(t, q, got)
		for i := range data {
			_, ok = parseQuery(data[:i])
			require.False(t, ok)
		}
	}
	for _, ids := range [][]PeerID{nil, {{}}, {{1}, {1}}, make([]PeerID, maxCircuitNodes+1)} {
		path, _ := parsePath(appendPath(nil, ids))
		require.Nil(t, path)
	}
}

func TestLookupFrameCapacity(t *testing.T) {
	sig := mldsa.MLDSA87().SignatureSize()
	q := query{Target: &PeerID{1}, Origin: make([]byte, maxControlFrame-maxQueryMetadata-sig), Visited: make([]PeerID, maxCircuitNodes-1), Route: true, Signature: make([]byte, sig), Expires: time.Now().UnixNano(), Budget: lookupLifetime}
	for i := range q.Visited {
		q.Visited[i][0] = byte(i + 2)
	}
	body := q.frame()
	require.Len(t, body, maxControlFrame)
	got, ok := parseQuery(body)
	require.True(t, ok)
	require.Equal(t, q, got)
	q.Origin = append(q.Origin, 0)
	require.Nil(t, q.frame())
	_, ok = parseQuery(append(body, 0))
	require.False(t, ok)
}

func FuzzControlFrames(f *testing.F) {
	f.Add((advert{Observed: netip.MustParseAddrPort("[2001:db8::1]:443")}).frame())
	f.Add((query{IP: netip.MustParseAddr("10.0.0.1"), Visited: []PeerID{{1}}, Expires: 2, Budget: 1, Origin: []byte{1}, Signature: []byte{2}}).frame())
	f.Fuzz(func(t *testing.T, b []byte) {
		if a, ok := parseAdvert(b); ok {
			require.Equal(t, b, a.frame())
		}
		if q, ok := parseQuery(b); ok {
			require.Equal(t, b, q.frame())
		}
		if path, rest := parsePath(b); path != nil {
			require.Equal(t, b[:len(b)-len(rest)], appendPath(nil, path))
		}
	})
}

func BenchmarkHello(b *testing.B) {
	f := newFixture(b, "", "")
	f.start()
	n := f.nodes[0]
	cred := n.cred.Load()
	s := &session{n: n, peer: f.nodes[1].id, localNode: cred.nodeChain, localGrant: cred.grantChain}
	a, _ := n.advert(s)
	require.NotEmpty(b, a.Record)
	b.ReportAllocs()
	for b.Loop() {
		data := a.frame()
		b.ReportMetric(float64(len(data)), "wire-B")
	}
}
