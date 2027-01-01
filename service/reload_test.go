package service

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/examples/demo"
	"gopkg.d7z.net/waysplice/firewall"
	"gopkg.d7z.net/waysplice/service/localapi"
	"gopkg.d7z.net/waysplice/waysplicegvisor"

	"github.com/stretchr/testify/require"
)

func TestFirewallReload(t *testing.T) {
	self := demo.NewHost(1)
	self.Groups = []string{"Ops", "007"}
	opts, err := demo.NodeOptions(self)
	require.NoError(t, err)
	dir := t.TempDir()
	require.NoError(t, demo.WriteCredentials(dir, opts[0].Auth))
	path := filepath.Join(dir, "node.yml")
	write := func(content string) {
		t.Helper()
		require.NoError(t, os.WriteFile(path, []byte("interface: {mode: none}\ntransport: {listen: {}}\n"+content), 0o600))
	}
	write("")
	c, err := loadConfig(path, Options{})
	require.NoError(t, err)
	node, trust, err := c.prepare(t.Context(), true)
	require.NoError(t, err)
	defer node.Close()
	require.True(t, node.ControlStatus().Firewall.DefaultOutbound)
	write(`firewall:
  inbound: [{proto: tcp, port: 80, groups: [007]}]
  outbound: [{proto: any, groups: [Ops, 007]}]
  forward: [{direction: in, proto: icmp, peer: any}]
`)
	report := c.reload(t.Context(), node, trust)
	require.Contains(t, report.Applied, "firewall")
	require.Equal(t, []string{"007"}, c.opts.Firewall.Inbound[0].Groups)
	require.Equal(t, []string{"Ops", "007"}, c.opts.Firewall.Outbound[0].Groups)
	before := node.ControlStatus().Firewall
	require.Equal(t, firewall.Status{InboundRules: 1, OutboundRules: 1, ForwardRules: 1}, before)
	require.Contains(t, c.reload(t.Context(), node, trust).Unchanged, "firewall")
	for _, bad := range []string{
		"null",
		"{wrong: []}",
		"{inbound: null}",
		"{outbound: null}",
		"{forward: [{proto: any, peer: any}]}",
		"{forward: [{direction: both, proto: any, peer: any}]}",
		"{inbound: [{direction: in, proto: any, peer: any}]}",
		"{inbound: [], inbound: []}",
		"{outbound: [{proto: tcp, port: 0, peer: any}]}",
		"{inbound: [{proto: any, peer: any, groups: []}]}",
		"{inbound: [{proto: any, peer: any, cidr: null}]}",
		"{inbound: [{proto: any, groups: [A], groups: [B]}]}",
		"{inbound: [{proto: any, peer: any, group: Ops}]}",
	} {
		write("firewall: " + bad)
		err := Check(t.Context(), path, Options{})
		require.Error(t, err, bad)
		report := c.reload(t.Context(), node, trust)
		require.Equal(t, []string{strings.TrimPrefix(err.Error(), path+": ")}, report.Failed, bad)
		require.Equal(t, before, node.ControlStatus().Firewall)
	}
	write("firewall: {outbound: []}")
	require.Contains(t, c.reload(t.Context(), node, trust).Applied, "firewall")
	require.Zero(t, node.ControlStatus().Firewall)
	write("")
	require.Contains(t, c.reload(t.Context(), node, trust).Applied, "firewall")
	require.True(t, node.ControlStatus().Firewall.DefaultOutbound)
	write("firewall: {}")
	require.Contains(t, c.reload(t.Context(), node, trust).Unchanged, "firewall")
}

func TestPathPolicyReload(t *testing.T) {
	opts, err := demo.NodeOptions(demo.NewHost(1))
	require.NoError(t, err)
	dir := t.TempDir()
	require.NoError(t, demo.WriteCredentials(dir, opts[0].Auth))
	path := filepath.Join(dir, "node.yml")
	ip := netip.MustParseAddr("fd13::2")
	const first = "path_policy:\n  default: direct-only\n  peers:\n    fd13::2: relay-only\n"
	write := func(policy string) {
		t.Helper()
		require.NoError(t, os.WriteFile(path, []byte("interface:\n  mode: none\ntransport:\n  listen: {}\n"+policy), 0o600))
	}
	write(first)
	svc, err := Start(t.Context(), path, Options{})
	require.NoError(t, err)
	defer func() { require.NoError(t, svc.Close()) }()
	pathPolicy := func() *localapi.PathPolicy {
		t.Helper()
		view, err := svc.Lookup(t.Context(), ip)
		require.NoError(t, err)
		return view.PathPolicy
	}
	require.Equal(t, &localapi.PathPolicy{Configured: "relay-only"}, pathPolicy())
	for i, invalid := range []string{
		"{peers: [fd13::2]}",
		"null",
		"{default: null}",
		"{default: ''}",
		"{default: prefer-static}",
		"{default: static-only}",
		"{peers: null}",
		"{peers: {'fd13::2': auto, 'fd13:0::2': direct-only}}",
		"{unknown: auto}",
	} {
		write("path_policy: " + invalid + "\nfirewall: {outbound: []}\n")
		report, err := svc.Reload(t.Context())
		require.NoError(t, err)
		if i == 0 {
			require.Contains(t, report.Applied, "firewall")
		}
		require.Len(t, report.Failed, 1, invalid)
		require.Contains(t, report.Failed[0], "path_policy:", invalid)
		require.Equal(t, &localapi.PathPolicy{Configured: "relay-only"}, pathPolicy())
	}
	write("path_policy:\n  default: direct-only\nfirewall: {inbound: [{proto: any, peer: any, groups: null}]}\n")
	report, err := svc.Reload(t.Context())
	require.NoError(t, err)
	require.Len(t, report.Failed, 1)
	require.Contains(t, report.Failed[0], "firewall")
	require.Contains(t, report.Applied, "path_policy")
	require.Equal(t, &localapi.PathPolicy{Configured: "direct-only"}, pathPolicy())

	for _, mode := range []string{"prefer-static", "static-only"} {
		write("path_policy:\n  peers:\n    fd13::2: " + mode + "\n")
		report, err := svc.Reload(t.Context())
		require.NoError(t, err)
		require.Empty(t, report.Failed)
		require.Equal(t, &localapi.PathPolicy{Configured: mode}, pathPolicy())
	}

	write("path_policy:\n  peers:\n    fd13::1: relay-only\n")
	require.ErrorContains(t, Check(t.Context(), path, Options{}), "must be another member's cluster primary address")
}

func TestReloadAppliesRevocationWhileCredentialsIncomplete(t *testing.T) {
	self := demo.NewHost(1)
	opts, err := demo.NodeOptions(self)
	require.NoError(t, err)
	dir := t.TempDir()
	require.NoError(t, demo.WriteCredentials(dir, opts[0].Auth))
	const original = "routes: {accept: [{prefix: 192.0.2.0/24, via: fd13::2}, {prefix: 2001:db8::/48}]}\nstatic_peers: ['tcp://[::1]:4242','udp://127.0.0.1:4242']\n"
	write := func(file, content string) {
		t.Helper()
		require.NoError(t, os.WriteFile(filepath.Join(dir, file), []byte(content), 0o600))
	}
	write("node.yml", original)
	t.Chdir(dir)
	c, err := loadConfig("node.yml", Options{})
	t.Chdir(t.TempDir())
	require.NoError(t, err)
	node, r, err := c.prepare(t.Context(), true)
	require.NoError(t, err)
	defer node.Close()

	write("node.yml", "routes: {accept: [{prefix: 2001:db8::/48}, {prefix: 192.0.2.0/24, via: fd13::2}]}\nstatic_peers: ['udp://127.0.0.1:4242','tcp://[0:0:0:0:0:0:0:1]:4242','udp://127.0.0.1:4242']\n")
	same := c.reload(t.Context(), node, r)
	require.Empty(t, same.Restart)
	require.Empty(t, same.Failed)
	write("node.yml", original+"upstream_peer: "+self.ID.String()+"\n")
	invalid := c.reload(t.Context(), node, r)
	require.Len(t, invalid.Failed, 1)
	require.Contains(t, invalid.Failed[0], "upstream_peer")
	upstream := "upstream_peer: " + (waysplice.PeerID{3}).String() + "\n"
	write("node.yml", upstream)
	invalid = c.reload(t.Context(), node, r)
	require.Len(t, invalid.Failed, 1)
	require.Contains(t, invalid.Failed[0], "static_peers")
	require.NotContains(t, invalid.Restart, "upstream_peer")
	write("node.yml", original+upstream)
	require.Equal(t, []string{"upstream_peer"}, c.reload(t.Context(), node, r).Restart)
	require.Zero(t, node.ControlStatus().UpstreamPeer)
	write("node.yml", original+"transport: {listen: {udp: ['0.0.0.0:4242', '[::]:4242']}}\n")
	require.Equal(t, []string{"transport.listen"}, c.reload(t.Context(), node, r).Restart)
	write("node.yml", strings.Replace(original, "fd13::2", "fd13::3", 1))
	require.Equal(t, []string{"routes"}, c.reload(t.Context(), node, r).Restart)
	write("node.yml", original+"max_circuits: 1024\ncircuits_per_neighbor: 256\n")
	resized, err := loadConfig(c.path, Options{})
	require.NoError(t, err)
	require.Equal(t, 1024, resized.opts.MaxCircuits)
	require.Equal(t, 256, resized.opts.InboundCircuitLimits.Default)
	require.Equal(t, 256, c.opts.InboundCircuitLimits.Default)
	require.ElementsMatch(t, []string{"max_circuits", "circuits_per_neighbor"}, c.reload(t.Context(), node, r).Restart)
	write("pki/grant.pem", "incomplete")
	write("node.yml", fmt.Sprintf("transport: {listen: {tcp: []}}\nstatic_peers: ['tcp://127.0.0.1:4000']\ntrust:\n  deny_peers: ['%s']\n", self.ID))
	require.Error(t, Check(t.Context(), c.path, Options{}))
	report := c.reload(t.Context(), node, r)
	require.ElementsMatch(t, []string{"transport.listen", "routes", "static_peers"}, report.Restart)
	require.Contains(t, report.Applied, "trust.policy")
	require.Len(t, report.Failed, 1)
	require.Contains(t, report.Failed[0], "credentials")
	require.False(t, node.ControlStatus().Ready)

	write("node.yml", original)
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	report = c.reload(canceled, node, r)
	require.Contains(t, report.Applied, "trust")
	require.Contains(t, report.Failed, "trust.policy: context canceled")
	report = c.reload(t.Context(), node, r)
	require.Contains(t, report.Unchanged, "trust.policy")
	require.True(t, node.ControlStatus().Ready)
}

func TestChaosForwardReload(t *testing.T) {
	server := demo.NewHost(2)
	server.Groups = []string{"Echo"}
	opts, err := demo.NodeOptions(demo.NewHost(1), server)
	require.NoError(t, err)
	dir := t.TempDir()
	require.NoError(t, demo.WriteCredentials(dir, opts[0].Auth))
	path := filepath.Join(dir, "node.yml")
	physical, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	opts[1].Transport.TCP4 = physical
	opts[1].Firewall.Inbound = []firewall.Rule{{Proto: "tcp", Port: "80", Peer: "any"}}
	peer, err := waysplice.New(t.Context(), opts[1])
	require.NoError(t, err)
	defer peer.Close()
	network, err := waysplicegvisor.NewNetwork(peer, waysplicegvisor.Options{}, waysplice.RouteTable{})
	require.NoError(t, err)
	defer network.Close()
	listener, err := network.ListenTCP(netip.MustParseAddrPort("[fd13::2]:80"))
	require.NoError(t, err)
	require.NoError(t, peer.Start())
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := listener.Accept()
		if err == nil {
			defer conn.Close()
			_, _ = io.Copy(conn, conn)
		}
	}()
	t.Cleanup(func() {
		_ = listener.Close()
		<-done
	})
	const allow = "firewall: {outbound: [{proto: tcp, port: 80, groups: [Echo]}]}\n"
	original := fmt.Sprintf(`management: false
transport: {listen: {}}
static_peers: ['tcp://%s']
forwards:
  - direction: host_to_mesh
    protocol: tcp
    listen: '127.0.0.1:0'
    target: '[fd13::2]:80'
  - {direction: in, protocol: tcp, listen: '10.13.0.1:0', target: '127.0.0.1:8080', proxy_protocol: v1}
`, physical.Addr()) + allow
	require.NoError(t, os.WriteFile(path, []byte(original), 0o600))
	t.Setenv("XDG_RUNTIME_DIR", filepath.Join(dir, "run"))
	svc, err := Start(t.Context(), path, Options{DefaultManagement: true})
	require.NoError(t, err)
	defer func() { require.NoError(t, svc.Close()) }()
	_, err = os.Lstat(localapi.DefaultSocket())
	require.ErrorIs(t, err, os.ErrNotExist)
	before, err := svc.Status(t.Context())
	require.NoError(t, err)
	require.Len(t, before.Forwards, 2)
	require.Equal(t, "v1", string(before.Forwards[1].ProxyProtocol))
	require.NotZero(t, before.Forwards[0].Listen.Port())
	conn, err := net.DialTimeout("tcp", before.Forwards[0].Listen.String(), time.Second)
	require.NoError(t, err)
	defer conn.Close()
	require.NoError(t, conn.SetDeadline(time.Now().Add(10*time.Second)))
	reload := func(content string) localapi.Report {
		t.Helper()
		require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
		report, err := svc.Reload(t.Context())
		require.NoError(t, err)
		return report
	}
	for _, tc := range []struct {
		content string
		restart []string
		applied []string
		failed  []string
	}{
		{content: "forwards: [", failed: []string{"config:"}},
		{content: strings.Replace(original, "[fd13::2]:80", "[fd13::2]:81", 1), restart: []string{"forwards"}},
		{content: strings.Replace(original, "proxy_protocol: v1", "proxy_protocol: v2", 1), restart: []string{"forwards"}},
		{
			content: strings.NewReplacer("proxy_protocol: v1", "proxy_protocol: v3", "tcp://", "invalid://").Replace(original),
			failed:  []string{"forwards[1].proxy_protocol", "static_peers[0]"},
		},
		{content: strings.Replace(original, "direction: host_to_mesh", "direction: out", 1)},
		{
			content: original + "path_policy: {default: prefer-direct}\nforwarding: {tcp_idle_timeout: 45m, udp_idle_timeout: 30s}\n",
			restart: []string{"forwarding"}, applied: []string{"path_policy"},
		},
		{
			content: strings.TrimPrefix(original, "management: false\n"),
			restart: []string{"management"}, applied: []string{"path_policy"},
		},
		{content: original},
	} {
		report := reload(tc.content)
		require.Len(t, report.Failed, len(tc.failed), "reload: %+v", report)
		for i, field := range tc.failed {
			require.Contains(t, report.Failed[i], field)
		}
		require.Equal(t, tc.restart, report.Restart)
		require.Equal(t, tc.applied, report.Applied)
		after, err := svc.Status(t.Context())
		require.NoError(t, err)
		require.True(t, after.Node.Ready)
		require.Equal(t, before.Forwards, after.Forwards)
		_, err = conn.Write([]byte("echo"))
		require.NoError(t, err)
		var reply [4]byte
		_, err = io.ReadFull(conn, reply[:])
		require.NoError(t, err)
		require.Equal(t, "echo", string(reply[:]))
	}
	// Withdraw the rule while the forwarded connection has unacknowledged
	// data, then let TCP retransmit over the same sockets after restoration.
	report := reload(strings.Replace(original, allow, "firewall: {outbound: []}\n", 1))
	require.Contains(t, report.Applied, "firewall")
	blocked, err := svc.Status(t.Context())
	require.NoError(t, err)
	require.Zero(t, blocked.Node.Firewall.ActiveFlows)
	_, err = conn.Write([]byte("resume"))
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		status, err := svc.Status(t.Context())
		return err == nil && status.Node.Firewall.DroppedOutbound > 0
	}, 3*time.Second, 10*time.Millisecond)
	partial := strings.Replace(original, "groups: [Echo]", "groups: [null]", 1)
	partial = strings.Replace(partial, "listen: {}", "listen: {automatic: true}", 1)
	report = reload(partial)
	require.Equal(t, []string{"transport.listen"}, report.Restart)
	require.Equal(t, []string{"firewall.outbound[0]: invalid group"}, report.Failed)
	blocked, err = svc.Status(t.Context())
	require.NoError(t, err)
	require.Zero(t, blocked.Node.Firewall.OutboundRules)
	require.Equal(t, before.Forwards, blocked.Forwards)

	report = reload(original)
	require.Contains(t, report.Applied, "firewall")
	var resumed [6]byte
	_, err = io.ReadFull(conn, resumed[:])
	require.NoError(t, err)
	require.Equal(t, "resume", string(resumed[:]))
}

func TestCredentialFilesReload(t *testing.T) {
	root, cluster, err := demo.NewIssuers()
	require.NoError(t, err)
	self := demo.NewHost(1)
	dir := t.TempDir()
	path := filepath.Join(dir, "node.yml")
	const config = "interface: {mode: none}\ntransport: {listen: {}}\n"
	require.NoError(t, os.WriteFile(path, []byte(config), 0o600))
	install := func(h demo.Host) string {
		t.Helper()
		opts, err := demo.NodeOptionsWithIssuers(root, cluster, h)
		require.NoError(t, err)
		require.NoError(t, demo.WriteCredentials(dir, opts[0].Auth))
		cert, err := x509.ParseCertificate(opts[0].Auth.Certificates.Node.Certificate[0])
		require.NoError(t, err)
		return cert.SerialNumber.String()
	}
	first := install(self)
	svc, err := Start(t.Context(), path, Options{})
	require.NoError(t, err)
	defer func() { require.NoError(t, svc.Close()) }()
	check := func(want string) {
		t.Helper()
		snapshot, err := svc.Status(t.Context())
		require.NoError(t, err)
		require.True(t, snapshot.Node.Ready)
		require.Equal(t, want, snapshot.Node.NodeSerial)
	}
	reload := func() localapi.Report {
		t.Helper()
		r, err := svc.Reload(t.Context())
		require.NoError(t, err)
		return r
	}
	check(first)
	other := demo.NewHost(2)
	install(other)
	require.Contains(t, reload().Restart, "pki.identity")
	check(first)
	replacement := install(self)
	check(first)
	require.NoError(t, os.WriteFile(path, []byte(config+"trust: {deny_certificates: [pki/node.pem]}\n"), 0o600))
	for range 2 {
		require.NotEmpty(t, reload().Failed)
		check(first)
	}
	require.NoError(t, os.WriteFile(path, []byte(config), 0o600))
	require.Contains(t, reload().Applied, "credentials")
	check(replacement)
	require.Contains(t, reload().Unchanged, "credentials")
	replacement = install(self)
	require.NoError(t, os.Chmod(filepath.Join(dir, "pki"), 0o500))
	defer func() { require.NoError(t, os.Chmod(filepath.Join(dir, "pki"), 0o700)) }()
	require.Contains(t, reload().Applied, "credentials")
	check(replacement)
}

func TestChaosRevocationExpiryAndRecovery(t *testing.T) {
	root, cluster, err := demo.NewIssuers()
	require.NoError(t, err)
	var data atomic.Pointer[[]byte]
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		if der := data.Load(); der != nil {
			w.Header().Set("Cache-Control", "max-age=600")
			_, _ = w.Write(*der)
		} else {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	defer server.Close()
	root.CRLURLs = []string{server.URL + "/root.crl"}
	opts, err := demo.NodeOptionsWithIssuers(root, cluster, demo.NewHost(1))
	require.NoError(t, err)
	dir := t.TempDir()
	require.NoError(t, demo.WriteCredentials(dir, opts[0].Auth))
	path := filepath.Join(dir, "node.yml")
	require.NoError(t, os.WriteFile(path, []byte("interface: {mode: none}\ntransport: {listen: {}}\n"), 0o600))
	var sockets atomic.Int32
	host := Options{SocketControl: func(_, addr string, _ syscall.RawConn) error {
		if addr == server.Listener.Addr().String() {
			sockets.Add(1)
		}
		return nil
	}}
	require.NoError(t, Check(t.Context(), path, host))
	require.Zero(t, requests.Load())
	svc, err := Start(t.Context(), path, host)
	require.NoError(t, err)
	defer func() { require.NoError(t, svc.Close()) }()
	snapshot := func() localapi.Snapshot {
		t.Helper()
		status, err := svc.Status(t.Context())
		require.NoError(t, err)
		return status
	}
	require.Eventually(t, func() bool { return requests.Load() > 0 }, time.Second, 10*time.Millisecond)
	require.Positive(t, sockets.Load())
	require.False(t, snapshot().Node.Ready)
	publish := func(n int64, ttl time.Duration) {
		t.Helper()
		now := time.Now()
		der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
			Number: big.NewInt(n), ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(ttl),
		}, root.Chain[0], root.Signer)
		require.NoError(t, err)
		data.Store(&der)
	}
	publish(1, 3*time.Second)
	_, err = svc.Reload(t.Context())
	require.NoError(t, err)
	require.True(t, snapshot().Node.Ready)
	data.Store(nil)
	_, err = svc.Reload(t.Context())
	require.NoError(t, err)
	require.True(t, snapshot().Node.Ready)
	require.Eventually(t, func() bool { return !snapshot().Node.Ready }, 5*time.Second, 20*time.Millisecond)
	publish(2, time.Hour)
	require.Eventually(t, func() bool { return snapshot().Node.Ready }, 8*time.Second, 20*time.Millisecond)
	require.Equal(t, "2", snapshot().Evidence[0].Number)
}
