package waysplice

import (
	"encoding/binary"
	"math/rand/v2"
	"net/netip"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"gopkg.d7z.net/waysplice/firewall"
	"gopkg.d7z.net/waysplice/internal/protocol"

	"github.com/stretchr/testify/require"
)

func TestMultipathRelay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t, "", "", "", "", "")
		f.cfg.Automatic = true
		for i := 1; i <= 3; i++ {
			f.cfg.Members[i].Transit = true
		}
		for i := range f.opts {
			f.opts[i].MaintenanceInterval = time.Hour
			f.opts[i].Probe.Interval = time.Second
		}
		f.start()
		a, left, right, shared, b := f.nodes[0], f.nodes[1], f.nodes[2], f.nodes[3], f.nodes[4]
		connectPipe(t, a, left)
		connectPipe(t, left, shared)
		connectPipe(t, shared, b)
		connectPipe(t, a, shared)
		connectPipe(t, a, right)
		connectPipe(t, right, b)
		require.NoError(t, a.SetPeerPathPolicy(b.id, RelayOnly))
		require.NoError(t, b.SetPeerPathPolicy(a.id, RelayOnly))
		require.NoError(t, a.startCircuit(t.Context(), []PeerID{a.id, left.id, shared.id, b.id}, false, nil))
		synctest.Wait()
		first := a.preferredSession(b.id, false)
		first.rtt = 4 * time.Millisecond
		a.preferredSession(shared.id, true).rtt = 3 * time.Millisecond
		a.preferredSession(right.id, true).rtt = 5 * time.Millisecond
		received := make(chan uint32, 1024)
		in, err := b.OpenIPPort(IPPortOptions{Deliver: func(_ PeerID, b []byte) { received <- binary.BigEndian.Uint32(b[40:]) }})
		require.NoError(t, err)
		out, err := a.OpenIPPort(IPPortOptions{Deliver: func(PeerID, []byte) {}})
		require.NoError(t, err)
		pkt := testIPv4(f.ips[0], b.Addresses().IPv4, string(make([]byte, 1180)))
		pkt[8], pkt[9], pkt[32], pkt[33] = 64, 6, 5<<4, 16
		binary.BigEndian.PutUint16(pkt[20:], 1200)
		binary.BigEndian.PutUint16(pkt[22:], 443)
		var sent uint32
		send := func(count int) {
			t.Helper()
			for range count {
				binary.BigEndian.PutUint32(pkt[40:], sent)
				require.NoError(t, out.WriteIP(b.id, pkt))
				sent++
			}
			synctest.Wait()
			advanceProbes(10 * time.Millisecond)
		}
		paths := a.peers[b.id]
		for range 2 {
			send(32)
			first.traffic.baseRTT = time.Millisecond
			first.rtt = 12 * time.Millisecond
			require.True(t, a.pingSession(first, time.Second))
		}
		// The faster neighbor is already on the first circuit.
		a.probeAlternatePaths(t.Context(), b.id)
		synctest.Wait()
		require.Len(t, paths.sessions, 2)
		second := paths.sessions[1]
		require.Equal(t, right.id, second.path[1])
		for range pathDecisionRounds + 1 {
			first.rtt, second.rtt = 12*time.Millisecond, 12*time.Millisecond
			first.traffic.baseRTT = time.Millisecond
			send(32)
			require.True(t, a.pingSession(second, time.Second))
			require.True(t, a.pingSession(first, time.Second))
		}
		require.NotNil(t, paths.split)
		for range 10 {
			send(24)
		}
		require.True(t, a.pingSession(first, time.Second))
		require.True(t, a.pingSession(second, time.Second))
		synctest.Wait()
		var sending int
		for _, st := range a.Paths() {
			if st.Peer != b.id {
				continue
			}
			require.True(t, st.Sending)
			require.Positive(t, st.StripedPackets)
			require.Positive(t, st.DeliveryBytesPerSecond)
			require.Zero(t, st.ReorderTimeouts)
			sending++
		}
		require.Equal(t, 2, sending)
		require.Len(t, received, int(sent))
		for i := range sent {
			require.Equal(t, i, <-received)
		}
		first.close()
		synctest.Wait()
		require.Same(t, second, a.preferredSession(b.id, false))
		send(8)
		require.EqualValues(t, sent, in.Stats().ReceivedPackets)
		require.EqualValues(t, sent, out.Stats().SentPackets)
		require.Zero(t, out.Stats().Queued)
	})
}

func TestChaosStripeArrival(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t, "", "")
		f.start()
		a, b := f.nodes[0], f.nodes[1]
		connectPipe(t, a, b)
		connectPipe(t, b, a)
		synctest.Wait()
		paths := b.peers[a.id].sessions
		var got []byte
		opts := IPPortOptions{Deliver: func(_ PeerID, b []byte) { got = append(got, b[20]) }}
		port, err := b.OpenIPPort(opts)
		require.NoError(t, err)
		deliver := func(run uint64, seq uint32) {
			buf := binary.BigEndian.AppendUint64(nil, run)
			buf = binary.BigEndian.AppendUint32(buf, seq)
			b.receiveStripe(paths[seq%2], append(buf, testIPv4(f.ips[0], f.ips[1], string([]byte{byte(seq)}))...))
		}
		rng := rand.New(rand.NewPCG(11, 23))
		for run := uint64(1); run <= 8; run++ {
			got = nil
			for _, seq := range rng.Perm(maxPeerQueue) {
				deliver(run, uint32(seq+1))
			}
			deliver(run, 1)
			require.Empty(t, got)
			deliver(run, 0)
			require.Len(t, got, maxPeerQueue+1)
			require.True(t, slices.IsSorted(got))
			require.Zero(t, port.reorderBytes)
		}
		got = nil
		deliver(10, 1)
		deliver(11, 0)
		advanceProbes(reorderWait)
		require.Equal(t, []byte{0, 1}, got)
		require.EqualValues(t, 1, paths[1].traffic.received.ReorderTimeouts)
		deliver(10, 0)
		require.Equal(t, []byte{0, 1, 0}, got)
		deliver(12, 1)
		require.NoError(t, b.ApplyFirewall(firewall.Config{}))
		advanceProbes(reorderWait)
		require.EqualValues(t, 1, port.Stats().FirewallInbound)
		deliver(13, 1)
		port.Close()
		port, err = b.OpenIPPort(opts)
		require.NoError(t, err)
		advanceProbes(reorderWait)
		require.Zero(t, port.Stats().RejectedInbound)
		require.NoError(t, b.ApplyFirewall(f.opts[1].Firewall))
		deliver(14, 1)
		require.NoError(t, b.SetPeerPathPolicy(a.id, Blocked))
		advanceProbes(reorderWait)
		require.EqualValues(t, 1, port.Stats().RejectedInbound)
		require.Len(t, got, 3)
	})
}

func TestUDPDeliveryFailover(t *testing.T) {
	f := newFixture(t, "both", "both")
	for i := range f.opts {
		f.opts[i].Probe.Interval = time.Hour
	}
	f.start()
	a, b := f.nodes[0], f.nodes[1]
	_, err := a.ConnectEndpoint(t.Context(), f.cfg.Members[1].Endpoints[0])
	require.NoError(t, err)
	udp := a.preferredSession(b.id, false)
	require.NotNil(t, udp.q)
	now := time.Now()
	var reply protocol.Pong
	// A Ping can overtake multiple small packets even when their sum exceeds one datagram.
	for range 3 {
		udp.finishIPWrite(&outboundPacket{frame: make([]byte, packetHeadroom+512)}, nil)
	}
	a.mu.Lock()
	udp.recordDeliveryLocked(a.peers[b.id], now, reply)
	pending := udp.streamCheck.pending
	a.mu.Unlock()
	require.Equal(t, noStreamCheck, pending)
	sample := func(received, dropped uint64) {
		a.mu.Lock()
		defer a.mu.Unlock()
		now = now.Add(time.Second)
		udp.rtt = 3 * time.Millisecond
		udp.traffic.sentPackets += 200
		udp.traffic.sentBytes += 200000
		reply.Packets += received
		reply.BytesReceived += received * 1000
		reply.Dropped += dropped
		udp.recordDeliveryLocked(a.peers[b.id], now, reply)
	}
	// A 40% spike leaves the smoothed loss above the threshold in a clean window.
	for i, lost := range []uint64{80, 80} {
		a.mu.Lock()
		udp.updateProbeStatsLocked(now, 3*time.Millisecond, uint64(i+1)*200, lost, true)
		a.mu.Unlock()
		sample(200, 0)
	}
	a.mu.Lock()
	require.Greater(t, udp.loss, 0.08)
	require.Zero(t, udp.windowLoss)
	require.False(t, udp.traffic.impaired)
	require.True(t, udp.healthy())
	a.mu.Unlock()
	sample(100, 100)
	sample(150, 0)
	require.Same(t, udp, a.preferredSession(b.id, false))
	a.mu.Lock()
	a.peers[b.id].directRetryAfter = time.Now().Add(directRetryDelay)
	a.mu.Unlock()
	sample(150, 0)
	require.Eventually(t, func() bool {
		st, ok := a.PreferredPath(b.id)
		return ok && st.Transport == "tcp" && st.SwitchReason == "delivery"
	}, 2*time.Second, time.Millisecond)
	a.mu.Lock()
	defer a.mu.Unlock()
	p := a.peers[b.id]
	tcp := p.active
	tcp.rtt = 50 * time.Millisecond
	require.False(t, udp.healthy())
	now = now.Add(pathHoldDown)
	udp.updateProbeStatsLocked(now, udp.rtt, 600, 80, true)
	for i := range pathDecisionRounds {
		udp.updateProbeStatsLocked(now, udp.rtt, 800+uint64(i)*200, 80, true)
		tcp.updateProbeStatsLocked(now, tcp.rtt, 0, 0, true)
		a.reviewPathQualityLocked(p, tcp, now)
		a.reviewPathQualityLocked(p, udp, now)
		if i < pathDecisionRounds-1 {
			require.Same(t, tcp, p.active)
		}
	}
	require.Same(t, udp, p.active)
	a.reviewSplitLocked(p, udp, now)
	require.Nil(t, p.split)
}

func TestMultipathFlowPlacement(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t, "", "")
		f.opts[0].Probe.Interval = time.Minute
		f.start()
		a, b := f.nodes[0], f.nodes[1]
		connectPipe(t, a, b)
		connectPipe(t, b, a)
		synctest.Wait()
		paths := a.peers[b.id]
		first, other := paths.sessions[0], paths.sessions[1]
		first.endpoint = netip.MustParseAddrPort("192.0.2.1:1234")
		other.endpoint = netip.MustParseAddrPort("192.0.2.2:1234")
		first.rtt, other.rtt = time.Millisecond, time.Millisecond
		first.traffic.sendRate, first.traffic.deliveryRate = 1<<20, 1<<20
		at := time.Now()
		var queue ipQueue
		choose := func(packet []byte) (*session, *outboundPacket) {
			ip, err := parseInnerPacket(packet)
			require.NoError(t, err)
			pkt := &outboundPacket{innerPacket: ip, frame: append(make([]byte, packetHeadroom), packet...)}
			return a.assignPacketLocked(paths, &queue, pkt, at), pkt
		}
		game := testUDP4(f.ips[0], f.ips[1], 20, 21)
		stream := testUDP4(f.ips[0], f.ips[1], 22, 21)
		// Pressure from a single UDP flow or the host shaper cannot justify a split.
		queue.lanes[0] = ipLane{path: first, bytes: 16 << 10}
		background := testUDP4(f.ips[0], f.ips[1], 23, 21)
		for i := range 8 {
			choose(game)
			at = at.Add(2 * time.Millisecond)
			if i < 3 {
				choose(game)
			} else {
				choose(background)
			}
			var limit uint64
			if i >= 3 && i < 6 {
				limit = 1 << 20
			}
			paths.capacity.offeredRate = 1 << 20
			paths.capacity.measurePressure(first, limit, true)
			samplePath(other, at, 1, 0)
			samplePath(first, at, 1, 0)
			a.reviewSplitLocked(paths, first, at)
			if i < 7 {
				require.Nil(t, paths.split)
			}
		}
		require.NotNil(t, paths.split)
		queue = ipQueue{}
		one, _ := choose(game)
		two, _ := choose(stream)
		require.Same(t, first, one)
		require.Same(t, other, two)
		for range 12 {
			s, pkt := choose(game)
			require.Same(t, one, s)
			require.Zero(t, pkt.run)
		}
		tcp := testIPv4(f.ips[0], f.ips[1], string(make([]byte, 20)))
		tcp[9], tcp[32], tcp[33] = 6, 5<<4, 16
		binary.BigEndian.PutUint32(tcp[20:], 123<<16|443)
		_, pkt := choose(tcp)
		flow := paths.capacity.flows[packetFlow(pkt.innerPacket, tcp)]
		flow.bytes, flow.sequence = minStripeBytes, ^uint32(0)
		flow.run = 8
		a.nextStripeID = flow.run
		_, old := choose(tcp)
		_, next := choose(tcp)
		require.Equal(t, ^uint32(0), old.sequence)
		require.Zero(t, next.sequence)
		require.Greater(t, next.run, old.run)

		// A gap on one path stops striping while other flows can still share.
		at = at.Add(time.Millisecond)
		other.recordDeliveryLocked(paths, at, protocol.Pong{ReorderTimeouts: 1})
		selected, single := choose(tcp)
		require.Same(t, first, selected)
		require.Zero(t, single.run)
		selected, _ = choose(stream)
		require.Same(t, two, selected)

		// A shared bottleneck brings no gain, even though both paths deliver.
		for range pathDecisionRounds {
			at = at.Add(time.Millisecond)
			selected, _ = choose(stream)
			require.Same(t, two, selected)
			first.traffic.sampledAt, other.traffic.sampledAt = at, at
			first.traffic.deliveryRate, other.traffic.deliveryRate = 1<<19, 1<<19
			a.reviewSplitLocked(paths, other, at)
		}
		require.Equal(t, "draining", first.pathStatusLocked(true).SplitState)
		selected, _ = choose(stream)
		require.Same(t, two, selected)
		selected, _ = choose(testUDP4(f.ips[0], f.ips[1], 40, 41))
		require.Same(t, first, selected)
		at = at.Add(time.Second)
		first.traffic.sampledAt, other.traffic.sampledAt = at, at
		first.traffic.deliveryRate = 1 << 20
		a.reviewSplitLocked(paths, first, at)
		require.Nil(t, paths.split)
		require.Equal(t, "no throughput gain", paths.splitReason)
		require.EqualValues(t, 1<<20, paths.capacity.failedRate)
	})
}

func TestMultipathQUICFrames(t *testing.T) {
	f := newFixture(t, "udp", "udp")
	f.start()
	a, b := f.nodes[0], f.nodes[1]
	require.NoError(t, a.ConnectPeerID(t.Context(), b.id))
	s := a.preferredSession(b.id, true)
	incoming := make(chan []byte, 2)
	_, err := b.OpenIPPort(IPPortOptions{Deliver: func(_ PeerID, b []byte) { incoming <- b }})
	require.NoError(t, err)
	_, err = a.OpenIPPort(IPPortOptions{Deliver: func(PeerID, []byte) {}})
	require.NoError(t, err)
	// A single run crosses the datagram budget without changing the IP payload.
	for seq, size := range []int{32, 4096} {
		b := testIPv4(f.ips[0], f.ips[1], string(make([]byte, size)))
		ip, err := parseInnerPacket(b)
		require.NoError(t, err)
		packet := &outboundPacket{innerPacket: ip, frame: append(make([]byte, packetHeadroom), b...), run: 3, sequence: uint32(seq)}
		tx := ipSubmission{session: s, outboundPacket: packet}
		require.NoError(t, tx.send(t.Context()))
		select {
		case got := <-incoming:
			require.Equal(t, b, got)
		case <-time.After(time.Second):
			t.Fatal("missing IP packet")
		}
	}
	require.EqualValues(t, 1, s.overflow.Load())
	pong, err := s.ping(t.Context())
	require.NoError(t, err)
	require.EqualValues(t, 2, pong.Packets)
	require.EqualValues(t, 32+4096+2*20, pong.BytesReceived)
}

func TestCapacityPressureAndRecovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t, "", "")
		f.opts[0].Probe.Interval = 2 * time.Second
		f.start()
		a, b := f.nodes[0], f.nodes[1]
		connectPipe(t, a, b)
		connectPipe(t, b, a)
		synctest.Wait()
		p := a.peers[b.id]
		primary, other := p.sessions[0], p.sessions[1]
		primary.endpoint = netip.MustParseAddrPort("192.0.2.1:42")
		other.endpoint = netip.MustParseAddrPort("192.0.2.2:42")
		primary.traffic.baseRTT = 20 * time.Millisecond
		other.traffic.baseRTT = 20 * time.Millisecond
		at := time.Now()
		round := func(rate uint64, queued bool) {
			at = at.Add(2 * time.Second)
			d := &primary.traffic
			d.sendRate, p.capacity.offeredRate, d.deliveryRate = rate, rate, rate
			p.capacity.queued = queued
			p.capacity.firstFlow = flowKey{protocol: 6, ports: 1}
			p.capacity.measurePressure(primary, 0, false)
			samplePath(other, at, 20, 0)
			samplePath(primary, at, 20, 0)
			a.reviewSplitLocked(p, primary, at)
		}
		for range 4 {
			round(1<<20, false)
		}
		require.Nil(t, p.split)
		other.kind = "ws"
		for range 3 {
			round(1<<20, true)
		}
		require.Nil(t, p.split)
		other.kind = primary.kind
		round(1<<20, true)
		require.NotNil(t, p.split)
		require.Equal(t, "trial", primary.pathStatusLocked(true).SplitState)
		for i := range 8 {
			at = at.Add(2 * time.Second)
			rate := uint64(1 << 20)
			if i == 1 || i >= 5 {
				rate = 16 << 10
			}
			for _, s := range p.sessions {
				s.traffic.sampledAt = at
				s.traffic.deliveryRate = rate
			}
			p.capacity.offeredRate = 2 * rate
			a.reviewSplitLocked(p, other, at)
			if i == 3 {
				require.Equal(t, "trial", primary.pathStatusLocked(true).SplitState)
			}
			if i >= 4 && i < 7 {
				require.Equal(t, "active", primary.pathStatusLocked(true).SplitState)
			}
		}
		require.Nil(t, p.split)
		require.Equal(t, "low demand", p.splitReason)
		require.Zero(t, p.capacity.failedRate)
		p.capacity.failedRate = 1 << 20
		p.capacity.failedCost = other.smoothedCost()
		for range 24 {
			round(1<<20, true)
		}
		require.Nil(t, p.split)
		for range 3 {
			round(3<<20, true)
		}
		require.NotNil(t, p.split)
		// The secondary can become primary during a capacity trial.
		for range 12 {
			at = at.Add(2 * time.Second)
			samplePath(primary, at, 80, 0)
			samplePath(other, at, 15, 0)
		}
		require.Same(t, other, p.active)
		require.Nil(t, p.split)
		require.Equal(t, "quality", p.switchReason)
	})
}
