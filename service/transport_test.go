package service

import (
	"context"
	"io"
	"log"
	"net"
	"net/netip"
	"slices"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"gopkg.d7z.net/waysplice"

	"github.com/stretchr/testify/require"
)

type intermittentContact struct {
	attempts  []time.Time
	connected bool
	cancel    context.CancelFunc
}

func (c *intermittentContact) EndpointDialNeeded(waysplice.PeerID, waysplice.Endpoint) bool {
	online := c.connected
	c.connected = false
	return !online
}

func (c *intermittentContact) ConnectEndpoint(context.Context, waysplice.Endpoint) (waysplice.PeerID, error) {
	c.attempts = append(c.attempts, time.Now())
	switch len(c.attempts) {
	case 7:
		c.connected = true
		return waysplice.PeerID{1}, nil
	case 9:
		c.cancel()
	}
	return waysplice.PeerID{}, waysplice.ErrPeerUnavailable
}

func TestStaticPeerRetryBackoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
		defer cancel()
		peer := &intermittentContact{cancel: cancel}
		maintainContact(ctx, peer, waysplice.Endpoint{Network: "tcp"}, log.New(io.Discard, "", 0))
		require.Len(t, peer.attempts, 9)
		for i, ceiling := range []time.Duration{2, 4, 8, 16, 30, 30, 2, 2} {
			maxWait := ceiling * time.Second
			wait := peer.attempts[i+1].Sub(peer.attempts[i])
			if i == 6 {
				// One healthy check delayed the next dial by one more second.
				require.Equal(t, 2*time.Second, wait)
			} else {
				require.GreaterOrEqual(t, wait, 3*maxWait/4)
				require.Less(t, wait, maxWait)
			}
		}
	})
}

func TestUplinkChangesRefreshAdvertisement(t *testing.T) {
	ctx := t.Context()
	p := testProfile(t, "transport: {listen: {automatic: true}}")
	var ip atomic.Value
	ip.Store(netip.Addr{})
	changes := make(chan struct{}, 8)
	svc, err := Start(ctx, "", Options{
		Profile:       func() *Profile { return p },
		UplinkIPv6:    func() netip.Addr { return ip.Load().(netip.Addr) },
		UplinkChanges: changes,
	})
	require.NoError(t, err)
	defer func() { require.NoError(t, svc.Close()) }()
	initial, err := svc.Status(ctx)
	require.NoError(t, err)
	i := slices.IndexFunc(initial.Listeners, func(ep waysplice.Endpoint) bool { return ep.Address.Addr().Is6() })
	if i < 0 {
		t.Skip("no UDP6 listener")
	}
	port := initial.Listeners[i].Address.Port()
	require.NotZero(t, port)
	require.Empty(t, initial.Advertised)
	for _, next := range []netip.Addr{netip.MustParseAddr("2001:db8:1::2"), netip.MustParseAddr("2001:db8:2::2"), {}, netip.MustParseAddr("2001:db8:1::2")} {
		ip.Store(next)
		for range 3 {
			changes <- struct{}{}
		}
		var want []waysplice.Endpoint
		if next.IsValid() {
			want = []waysplice.Endpoint{{Network: "udp", Address: netip.AddrPortFrom(next, port)}}
		}
		require.Eventually(t, func() bool {
			st, err := svc.Status(ctx)
			return err == nil && st.Node.Instance == initial.Node.Instance && slices.Equal(st.Listeners, initial.Listeners) && slices.Equal(st.Advertised, want)
		}, 3*time.Second, 10*time.Millisecond)
	}
}

func TestMissingAutomaticListenerRecovery(t *testing.T) {
	ctx := t.Context()
	pc, err := net.ListenPacket("udp6", "[::]:0")
	if err != nil {
		t.Skip("UDP6 unavailable")
	}
	require.NoError(t, pc.Close())
	var available atomic.Bool
	var attempts atomic.Int32
	changes := make(chan struct{}, 1)
	p := testProfile(t, "transport: {listen: {automatic: true}}")
	opts := Options{
		Profile: func() *Profile { return p }, UplinkChanges: changes,
		SocketControl: func(network, _ string, _ syscall.RawConn) error {
			if network == "udp6" && !available.Load() {
				attempts.Add(1)
				return syscall.EAFNOSUPPORT
			}
			return nil
		},
	}
	svc, err := Start(ctx, "", opts)
	require.NoError(t, err)
	defer func() { require.ErrorIs(t, svc.Close(), ErrInterfaceUnavailable) }()
	initial, err := svc.Status(ctx)
	require.NoError(t, err)
	require.Len(t, initial.Listeners, 1)
	require.True(t, initial.Listeners[0].Address.Addr().Is4())
	changes <- struct{}{}
	require.Eventually(t, func() bool { return attempts.Load() >= 2 }, 2*time.Second, time.Millisecond)
	_, err = svc.Status(ctx)
	require.NoError(t, err)
	available.Store(true)
	changes <- struct{}{}
	select {
	case <-svc.Done():
		require.ErrorIs(t, svc.Wait(), ErrInterfaceUnavailable)
	case <-time.After(2 * time.Second):
		t.Fatal("automatic listener did not request a restart")
	}
	next, err := Start(ctx, "", opts)
	require.NoError(t, err)
	defer func() { require.NoError(t, next.Close()) }()
	restored, err := next.Status(ctx)
	require.NoError(t, err)
	require.Len(t, restored.Listeners, 2)
}
