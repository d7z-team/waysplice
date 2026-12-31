//go:build (linux && !android) || windows || (darwin && !ios)

package platform

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/client/internal/i18n"
	"gopkg.d7z.net/waysplice/examples/demo"
	"gopkg.d7z.net/waysplice/firewall"
	"gopkg.d7z.net/waysplice/service"

	"github.com/stretchr/testify/require"
)

func testProfile(t *testing.T) *service.Profile {
	t.Helper()
	opts, err := demo.NodeOptions(demo.NewHost(2))
	require.NoError(t, err)
	return deploymentFixture(t, opts[0].Auth, service.ModeVPN, "transport: {listen: {automatic: true}}")
}

func deploymentFixture(t *testing.T, auth waysplice.AuthOptions, mode, config string) *service.Profile {
	t.Helper()
	files, err := demo.CredentialFiles(auth)
	require.NoError(t, err)
	return &service.Profile{
		Mode: mode, Config: []byte(config), Root: files["pki/root.pem"], Key: files["pki/node.key"],
		Node: files["pki/node.pem"], Grant: files["pki/grant.pem"],
	}
}

func TestHelperRequiresDedicatedVPNStartup(t *testing.T) {
	vpn := &service.Profile{Mode: service.ModeVPN}
	for _, req := range []Request{
		{Profile: &service.Profile{Mode: service.ModeForward}},
		{Profile: vpn, IP: netip.MustParseAddr("10.13.0.1")},
		{Profile: vpn, Paths: &waysplice.PathPolicy{}},
	} {
		client, server := net.Pipe()
		require.NoError(t, client.SetDeadline(time.Now().Add(5*time.Second)))
		done := make(chan error, 1)
		go func() { done <- serveControl(t.Context(), server, service.Options{}, nil) }()
		require.NoError(t, send(client, req))
		var out Result
		require.NoError(t, receive(client, &out))
		require.NoError(t, client.Close())
		require.ErrorIs(t, <-done, i18n.Problem{Code: "error.modeMismatch"})
		require.Equal(t, &i18n.Problem{Code: "error.modeMismatch"}, out.Error)
	}
}

func TestHelperReportsStartupAndRollbackErrors(t *testing.T) {
	failure := errors.Join(i18n.Problem{Code: "error.dnsBackend"}, errors.New("link cleanup failed"))
	peer, server := net.Pipe()
	defer peer.Close()
	require.NoError(t, peer.SetDeadline(time.Now().Add(5*time.Second)))
	opts := service.Options{OpenInterface: func(context.Context, service.InterfaceConfig) (io.ReadWriteCloser, error) {
		return nil, failure
	}}
	done := make(chan error, 1)
	go func() { done <- serveControl(t.Context(), server, opts, nil) }()
	require.NoError(t, send(peer, Request{Profile: testProfile(t)}))
	var reply Result
	require.NoError(t, receive(peer, &reply))
	err := <-done
	require.ErrorIs(t, err, failure)
	require.NotNil(t, reply.Error)
	require.EqualError(t, reply.Error, err.Error())
	lang := i18n.Language("de")
	require.Equal(t, "node.yml: "+lang.T("error.dnsBackend")+"\nlink cleanup failed", lang.Explain(reply.Error))
}

func TestChaosNetworkSwitchAndReload(t *testing.T) {
	root, issuer, err := demo.NewIssuers()
	require.NoError(t, err)
	host := demo.NewHost(2)
	issue := func(group string) *service.Profile {
		t.Helper()
		host.Groups = []string{group}
		opts, err := demo.NodeOptionsWithIssuers(root, issuer, host)
		require.NoError(t, err)
		return deploymentFixture(t, opts[0].Auth, service.ModeVPN,
			"transport: {listen: {}}\nroutes: {advertise: [192.0.2.0/24]}")
	}
	var opened atomic.Int32
	changes := make(chan struct{}, 1)
	peer, server := net.Pipe()
	defer peer.Close()
	require.NoError(t, peer.SetDeadline(time.Now().Add(12*time.Second)))
	closed := make(chan error, 1)
	opts := service.Options{OpenInterface: func(ctx context.Context, plan service.InterfaceConfig) (io.ReadWriteCloser, error) {
		if opened.Add(1) == 2 {
			return nil, service.ErrInterfaceUnavailable
		}
		a, b := net.Pipe()
		context.AfterFunc(ctx, func() { _ = a.Close() })
		return b, nil
	}}
	session, revoke := context.WithCancel(t.Context())
	defer revoke()
	go func() { closed <- serveControl(session, server, opts, changes) }()
	exchange := func(q Request) Result {
		t.Helper()
		require.NoError(t, send(peer, q))
		var result Result
		require.NoError(t, receive(peer, &result))
		return result
	}
	host.CertificateRoutes = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
	original := issue("Dev")
	original.Overrides = service.NodeOverrides{Relay: new(true), Listen: &service.ListenerConfig{Endpoints: service.Endpoints{UDP: []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:0")}}}}
	status := exchange(Request{Profile: original})
	require.Empty(t, status.Error)
	require.Equal(t, []string{"Dev"}, status.Snapshot.Node.Groups)
	require.True(t, status.Snapshot.Relay.Enabled)
	require.Len(t, status.Snapshot.Listeners, 1)
	require.NotZero(t, status.Snapshot.Listeners[0].Address.Port())
	require.NotEmpty(t, exchange(Request{Node: original.Node, Grant: []byte("incomplete")}).Error)
	require.Equal(t, []string{"Dev"}, exchange(Request{}).Snapshot.Node.Groups)
	host.TopologyRead = true
	ops := issue("Ops")
	status = exchange(Request{Node: ops.Node, Grant: ops.Grant})
	require.Empty(t, status.Error)
	require.Equal(t, []string{"Ops"}, status.Snapshot.Node.Groups)
	require.True(t, status.Snapshot.Node.TopologyRead)
	view := exchange(Request{Topology: QueryTopology})
	for view.TopologyPending {
		time.Sleep(10 * time.Millisecond)
		view = exchange(Request{Topology: pollTopology})
	}
	require.Nil(t, view.Error)
	require.NotNil(t, view.Topology)
	require.Equal(t, host.ID, view.Topology.Observer)
	require.Len(t, view.Topology.Reports, 1)
	require.EqualValues(t, 1, opened.Load())
	filter := &firewall.Config{Outbound: []firewall.Rule{{Proto: "udp", Port: "53", Peer: "any"}}}
	status = exchange(Request{Firewall: filter})
	require.Nil(t, status.Error)
	require.Equal(t, 1, status.Snapshot.Node.Firewall.OutboundRules)
	paths := &waysplice.PathPolicy{Default: waysplice.PreferDirect}
	require.Nil(t, exchange(Request{Paths: paths}).Error)
	require.NotNil(t, exchange(Request{Firewall: filter, Paths: paths}).Error)
	mixed := exchange(Request{Node: original.Node, Grant: original.Grant, Firewall: &firewall.Config{}})
	require.Equal(t, &i18n.Problem{Code: "error.modeMismatch"}, mixed.Error)
	require.NotNil(t, exchange(Request{Paths: &waysplice.PathPolicy{Default: waysplice.RelayOnly}}).Error)
	require.NotNil(t, exchange(Request{Firewall: &firewall.Config{Inbound: []firewall.Rule{{Proto: "tcp"}}}}).Error)
	require.EqualValues(t, 1, opened.Load())
	host.CertificateRoutes = nil
	guest := issue("Guest")
	status = exchange(Request{Node: guest.Node, Grant: guest.Grant})
	require.NotNil(t, status.Error)
	require.Contains(t, status.Error.Value, "routes.advertise")
	changes <- struct{}{}
	require.Eventually(t, func() bool { return exchange(Request{}).Recovering }, time.Second, 10*time.Millisecond)
	for range 20 {
		select {
		case changes <- struct{}{}:
		default:
		}
	}
	require.Eventually(t, func() bool { return exchange(Request{}).Snapshot.Node.Ready }, 6*time.Second, 30*time.Millisecond)
	status = exchange(Request{IP: netip.MustParseAddr("10.13.0.3")})
	require.Equal(t, "primary", status.Destination.Kind)
	require.True(t, status.Snapshot.Relay.Enabled)
	require.Len(t, status.Snapshot.Listeners, 1)
	require.Equal(t, "prefer-direct", status.Destination.PathPolicy.Configured)
	require.Equal(t, 1, status.Snapshot.Node.Firewall.OutboundRules)
	status = exchange(Request{Firewall: &firewall.Config{Outbound: []firewall.Rule{}}})
	require.Nil(t, status.Error)
	require.False(t, status.Snapshot.Node.Firewall.DefaultOutbound)
	require.Zero(t, status.Snapshot.Node.Firewall.OutboundRules)
	status = exchange(Request{Firewall: &firewall.Config{}})
	require.Nil(t, status.Error)
	require.True(t, status.Snapshot.Node.Firewall.DefaultOutbound)
	require.Zero(t, status.Snapshot.Node.Firewall.OutboundRules)
	require.Equal(t, []string{"Ops"}, status.Snapshot.Node.Groups)
	require.EqualValues(t, 3, opened.Load())
	changes <- struct{}{}
	require.Eventually(t, func() bool { return exchange(Request{}).Recovering }, time.Second, 10*time.Millisecond)
	revoke()
	select {
	case err := <-closed:
		require.NoError(t, err)
		require.EqualValues(t, 3, opened.Load())
		_, err = peer.Read(make([]byte, 1))
		require.ErrorIs(t, err, io.EOF)
	case <-time.After(time.Second):
		t.Fatal("recovery continued after VPN authorization was revoked")
	}
}

func TestChaosDisconnectDuringStartup(t *testing.T) {
	p := testProfile(t)
	peer, server := net.Pipe()
	defer peer.Close()
	started, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		_ = serveControl(t.Context(), server, service.Options{OpenInterface: func(ctx context.Context, _ service.InterfaceConfig) (io.ReadWriteCloser, error) {
			close(started)
			<-ctx.Done()
			return nil, ctx.Err()
		}}, nil)
	}()
	require.NoError(t, send(peer, Request{Profile: p}))
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("device startup timed out")
	}
	require.NoError(t, peer.Close())
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("startup not canceled")
	}
}

func TestControlMessageBoundary(t *testing.T) {
	var buf bytes.Buffer
	msg := strings.Repeat("x", maxMessage-2)
	require.Error(t, send(&buf, msg+"x"))
	require.Zero(t, buf.Len())
	require.NoError(t, send(&buf, msg))
	var got string
	require.NoError(t, receive(&buf, &got))
	require.Equal(t, msg, got)
	require.NoError(t, binary.Write(&buf, binary.BigEndian, uint32(maxMessage+1)))
	require.ErrorContains(t, receive(&buf, &got), "VPN message")
}

type brokenLink struct{ net.Conn }

func (l brokenLink) Close() error {
	return errors.Join(l.Conn.Close(), errors.New("DNS cleanup failed"))
}

func TestHelperReportsCleanupDuringNetworkSwitch(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	h := host{mode: service.ModeVPN, options: service.Options{
		OpenInterface: func(context.Context, service.InterfaceConfig) (io.ReadWriteCloser, error) { return brokenLink{b}, nil },
	}}
	_, err := h.handleRequest(t.Context(), Request{Profile: testProfile(t)})
	require.NoError(t, err)
	err = h.retryUplink()
	require.ErrorIs(t, err, service.ErrDeviceCleanup)
	require.ErrorContains(t, err, "DNS cleanup failed")
	require.Nil(t, h.retry)
}

func TestStartupFailureSurvivesClosedControlChannel(t *testing.T) {
	h := host{mode: service.ModeVPN, options: service.Options{
		OpenInterface: func(context.Context, service.InterfaceConfig) (io.ReadWriteCloser, error) {
			return nil, errors.Join(service.ErrInterfaceUnavailable, service.ErrDeviceCleanup)
		},
	}}
	requests := make(chan Request, 1)
	requests <- Request{Profile: testProfile(t)}
	err := h.serve(t.Context(), requests, func(Result) error { return io.ErrClosedPipe })
	require.ErrorIs(t, err, io.ErrClosedPipe)
	require.ErrorIs(t, err, service.ErrDeviceCleanup)
	require.Nil(t, h.retry)
}
