package waysplice

import (
	"io"
	"net"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"gopkg.d7z.net/waysplice/internal/protocol"

	"github.com/stretchr/testify/require"
)

func TestPeerQueuesDuringDial(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const fullQueues = maxPortQueue / maxPeerQueue
		f := newFixture(t, "")
		f.cfg.EnableBroadcast = true
		for i := range fullQueues + 1 {
			ip := f.cfg.Members[i].IPv4.Next()
			f.cfg.Members = append(f.cfg.Members, Member{ID: labPeer(ip), IPv4: ip, IPv6: labAddresses(ip).IPv6})
		}
		f.start()
		n := f.nodes[0]
		port, err := n.OpenIPPort(IPPortOptions{Deliver: func(PeerID, []byte) {}})
		require.NoError(t, err)

		// A selected instance still needs to reconnect before it can burst.
		peers := f.cfg.Members[1:]
		selected := peers[0].ID
		n.mu.Lock()
		n.conflicts[selected] = instanceConflict{keep: InstanceID{1}, confirmedAt: time.Now(), selected: true}
		n.mu.Unlock()

		// Keep the initial broadcast waiting for a dial slot on every queue.
		for range cap(n.sharedAddressDialSlots) {
			n.sharedAddressDialSlots <- struct{}{}
		}
		write := func(dst netip.Addr) error {
			return port.WriteIP(PeerID{}, testIPv4(f.ips[0], dst, "pending"))
		}
		require.NoError(t, write(limitedBroadcast))
		synctest.Wait()
		require.Zero(t, port.Stats().Queued)
		for _, peer := range peers[:fullQueues] {
			for range maxPeerQueue {
				require.NoError(t, write(peer.IPv4))
			}
			require.ErrorIs(t, write(peer.IPv4), ErrQueueFull)
		}
		spare := peers[fullQueues].IPv4
		require.ErrorIs(t, write(spare), ErrQueueFull)
		stats := port.Stats()
		require.Equal(t, maxPortQueue, stats.Queued)
		require.EqualValues(t, len(peers), stats.PeerQueueDrops)
		require.Equal(t, stats.PeerQueueDrops, stats.RejectedOutbound)
		require.Equal(t, maxPeerQueue, port.ClearPending(selected))
		require.NoError(t, write(spare))
	})
}

func TestChaosStalledSubmissionFailover(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t, "", "")
		f.start()
		a, b := f.nodes[0], f.nodes[1]
		connectPipe(t, a, b)
		connectPipe(t, b, a)
		synctest.Wait()
		stall := func(s *session) net.Conn {
			if s.ipStream != nil {
				s.ipStream.Close()
			}
			writer, reader := net.Pipe()
			t.Cleanup(func() {
				writer.Close()
				reader.Close()
			})
			s.ipStream = writer
			return reader
		}
		var received []byte
		_, err := b.OpenIPPort(IPPortOptions{Deliver: func(_ PeerID, pkt []byte) {
			received = append(received, pkt[20])
		}})
		require.NoError(t, err)
		port, err := a.OpenIPPort(IPPortOptions{Deliver: func(PeerID, []byte) {}})
		require.NoError(t, err)
		pkt := testIPv4(f.ips[0], f.ips[1], "\x00")
		send := func(seq ...byte) {
			t.Helper()
			for _, i := range seq {
				pkt[20] = i
				require.NoError(t, port.WriteIP(b.id, pkt))
			}
			synctest.Wait()
		}
		first := a.preferredSession(b.id, false)
		firstReader := stall(first)
		send(1, 2, 3)
		require.Equal(t, 2, a.Paths()[0].PeerQueued)
		require.False(t, a.pingSession(first, 0))
		synctest.Wait()
		next, ok := a.PreferredPath(b.id)
		require.True(t, ok)
		require.Equal(t, "failover", next.SwitchReason)
		require.Equal(t, time.Now(), next.LastSwitch)
		require.Zero(t, next.PeerQueued)
		require.Equal(t, []byte{2, 3}, received)

		// The second path stalls before the first write returns. Only one
		// outstanding write may be left behind at a time.
		second := a.preferredSession(b.id, false)
		secondReader := stall(second)
		send(4, 5)
		require.True(t, a.pingSession(first, a.o.DialTimeout))
		require.False(t, a.pingSession(second, 0))
		synctest.Wait()
		require.Equal(t, 1, port.Stats().Queued)
		read := func(conn net.Conn, seq byte) {
			t.Helper()
			frame := make([]byte, protocol.HeaderSize+len(pkt))
			_, err := io.ReadFull(conn, frame)
			require.NoError(t, err)
			require.Equal(t, seq, frame[protocol.HeaderSize+20])
			synctest.Wait()
		}
		read(firstReader, 1)
		require.Zero(t, port.Stats().Queued)
		read(firstReader, 5)
		read(secondReader, 4)
		require.EqualValues(t, 5, port.Stats().SentPackets)
		require.Empty(t, port.queues)

		// If only the data stream stalls, Ping stays healthy. The timed-out
		// submission must not be replayed or discard the rest of the queue.
		require.True(t, a.pingSession(second, a.o.DialTimeout))
		send(6)
		require.True(t, a.pingSession(first, a.o.DialTimeout))
		start := time.Now()
		// The first packet behind a stalled write can switch before the next probe.
		advanceProbes(300 * time.Millisecond)
		require.Same(t, first, a.preferredSession(b.id, false))
		send(7)
		require.Same(t, second, a.preferredSession(b.id, false))
		send(8, 9)
		read(secondReader, 7)
		read(secondReader, 8)
		read(secondReader, 9)
		advanceProbes(time.Until(start.Add(a.o.DialTimeout)))
		require.EqualValues(t, 1, port.Stats().RejectedOutbound)
		require.True(t, a.pingSession(first, a.o.DialTimeout))
		next, ok = a.PreferredPath(b.id)
		require.True(t, ok)
		require.Equal(t, "write stalled", next.SwitchReason)
		require.True(t, next.LastSwitch.After(start))
		require.True(t, next.LastSwitch.Before(start.Add(a.o.DialTimeout)))
		require.EqualValues(t, 8, port.Stats().SentPackets)

		// With no backup, the next packet can reopen the data stream even if
		// a probe already reported the stall before the write deadline.
		first.close()
		synctest.Wait()
		send(10, 11, 12)
		advanceProbes(a.o.DialTimeout)
		require.Equal(t, []byte{2, 3, 11, 12}, received)
		require.EqualValues(t, 2, port.Stats().RejectedOutbound)
	})
}

func TestChaosPeerBurstDuringRateChange(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t, "", "")
		f.start()
		a, b := f.nodes[0], f.nodes[1]
		connectPipe(t, a, b)

		var received []byte
		_, err := b.OpenIPPort(IPPortOptions{Deliver: func(_ PeerID, pkt []byte) {
			received = append(received, pkt[20])
		}})
		require.NoError(t, err)
		// Pause after submission so only the test advances the queue.
		resume := make(chan struct{}, 1)
		port, err := a.OpenIPPort(IPPortOptions{
			Deliver: func(PeerID, []byte) {},
			ObserveTransmit: func(TransmitResult) {
				select {
				case <-resume:
				case <-t.Context().Done():
				}
			},
		})
		require.NoError(t, err)
		pkt := testIPv4(f.ips[0], f.ips[1], "\x00")
		write := func(seq byte) error {
			pkt[20] = seq
			return port.WriteIP(b.id, pkt)
		}

		require.NoError(t, write(0))
		synctest.Wait()
		for range maxPeerQueue + 1 {
			require.NoError(t, write(255))
		}
		f.cfg.Members[0].BytesPerSecond = 1
		require.NoError(t, a.ApplyTopology(t.Context(), f.cfg))
		require.ErrorIs(t, write(255), ErrQueueFull)
		require.Equal(t, maxPeerQueue+1, port.ClearPending(b.id))
		resume <- struct{}{}
		synctest.Wait()
		f.cfg.Members[0].BytesPerSecond = 0
		require.NoError(t, a.ApplyTopology(t.Context(), f.cfg))

		require.NoError(t, write(1))
		synctest.Wait()
		time.Sleep(peerBurstWindow - time.Nanosecond)
		want := []byte{0, 1}
		for range maxPeerBurst {
			seq := byte(len(want))
			require.NoError(t, write(seq))
			want = append(want, seq)
		}
		require.ErrorIs(t, write(255), ErrQueueFull)
		resume <- struct{}{}
		synctest.Wait()
		require.Equal(t, maxPeerBurst-1, port.Stats().Queued)
		time.Sleep(time.Nanosecond)
		require.ErrorIs(t, write(255), ErrQueueFull)
		close(resume)
		synctest.Wait()
		require.Equal(t, want, received)
		stats := port.Stats()
		require.Zero(t, stats.Queued)
		require.EqualValues(t, 3, stats.PeerQueueDrops)
	})
}

func TestBoundedGroupQueues(t *testing.T) {
	f := newFixture(t, "tcp", "tcp", "tcp")
	f.cfg.EnableBroadcast = true
	f.cfg.Members[0].BytesPerSecond = 1
	f.start()
	n := f.nodes[0]
	for _, ip := range f.ips[1:] {
		require.NoError(t, n.ConnectPeer(t.Context(), ip))
	}
	p, err := n.OpenIPPort(IPPortOptions{Deliver: func(PeerID, []byte) {}})
	require.NoError(t, err)
	require.True(t, n.shaper.limiter.AllowN(time.Now(), MaxIPPacketSize+1))
	write := func(dst netip.Addr) error { return p.WriteIP(PeerID{}, testIPv4(f.ips[0], dst, "bounded")) }
	require.NoError(t, write(f.ips[1]))
	require.Eventually(t, func() bool { return p.Stats().Queued == 0 }, time.Second, time.Millisecond)
	for range maxPeerQueue {
		require.NoError(t, write(f.ips[1]))
	}
	require.NoError(t, write(limitedBroadcast))
	require.Eventually(t, func() bool { return p.Stats().Queued == maxPeerQueue }, time.Second, time.Millisecond)
	for range maxPeerQueue {
		require.NoError(t, write(f.ips[2]))
	}
	require.ErrorIs(t, write(limitedBroadcast), ErrQueueFull)
	require.EqualValues(t, 3, p.Stats().RejectedOutbound)
	f.cfg.EnableBroadcast = false
	require.NoError(t, n.ApplyTopology(t.Context(), f.cfg))
	require.Eventually(t, func() bool {
		stats := p.Stats()
		return stats.RejectedOutbound == 4 && stats.Queued == 2*maxPeerQueue-1
	}, time.Second, time.Millisecond)
	require.ErrorIs(t, write(limitedBroadcast), ErrPathPolicy)
	before := p.Stats()
	require.NoError(t, n.Close())
	after := p.Stats()
	// Each peer has one packet in flight. Shutdown discards the backlog.
	require.Equal(t, before.RejectedOutbound+2, after.RejectedOutbound)
	require.EqualValues(t, 3, after.PeerQueueDrops)
	require.Zero(t, after.DiscoveryQueueDrops)
	require.Zero(t, after.Queued)
	require.Zero(t, after.SentPackets)
}
