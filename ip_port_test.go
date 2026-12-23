package waysplice

import (
	"net"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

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

func TestChaosPeerBurstDuringRateChange(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t, "", "")
		f.start()
		a, b := f.nodes[0], f.nodes[1]
		left, right := net.Pipe()
		defer left.Close()
		defer right.Close()
		accepted := make(chan error, 1)
		go func() {
			_, err := b.attachTLS(b.ctx, right, a.id, nil, false, nil, netip.AddrPort{})
			accepted <- err
		}()
		_, err := a.attachTLS(a.ctx, left, b.id, nil, true, nil, netip.AddrPort{})
		require.NoError(t, err)
		require.NoError(t, <-accepted)

		var received []byte
		_, err = b.OpenIPPort(IPPortOptions{Deliver: func(_ PeerID, pkt []byte) {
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
