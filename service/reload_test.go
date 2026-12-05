package service

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/examples/demo"
	"gopkg.d7z.net/waysplice/pki"
	"gopkg.d7z.net/waysplice/service/localapi"
	"gopkg.d7z.net/waysplice/waysplicegvisor"

	"github.com/stretchr/testify/require"
)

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
		require.NoError(t, os.WriteFile(path, []byte("revocation: {required: false}\ninterface:\n  mode: none\ntransport:\n  listen: {}\n"+policy), 0o600))
	}
	write(first)
	svc, err := Start(t.Context(), path, Options{})
	require.NoError(t, err)
	defer func() { require.NoError(t, svc.Close()) }()
	pathPolicy := func() *localapi.PathPolicy {
		t.Helper()
		view, err := svc.Status(t.Context(), ip)
		require.NoError(t, err)
		require.NotNil(t, view.Destination)
		return view.Destination.PathPolicy
	}
	require.Equal(t, &localapi.PathPolicy{Configured: "relay-only"}, pathPolicy())
	write(first + "    fd13:0::2: auto\n")
	report, err := svc.Reload(t.Context())
	require.NoError(t, err)
	require.Contains(t, strings.Join(report.Failed, " "), "path_policy: peers: duplicate address fd13::2")
	require.Equal(t, &localapi.PathPolicy{Configured: "relay-only"}, pathPolicy())
	write("path_policy:\n  default: direct-only\n")
	report, err = svc.Reload(t.Context())
	require.NoError(t, err)
	require.Empty(t, report.Failed)
	require.Contains(t, report.Applied, "path_policy")
	require.Equal(t, &localapi.PathPolicy{Configured: "direct-only"}, pathPolicy())

	write("path_policy:\n  peers:\n    fd13::1: relay-only\n")
	require.ErrorContains(t, Check(t.Context(), path, Options{}), "must be another member's cluster primary address")
}

func TestReloadAppliesRevocationWhileCredentialsIncomplete(t *testing.T) {
	self := demo.NewHost(1)
	opts, err := demo.NodeOptions(self)
	require.NoError(t, err)
	dir := t.TempDir()
	require.NoError(t, demo.WriteCredentials(dir, opts[0].Auth))
	const original = "revocation: {required: false}\nroutes: {accept: [{prefix: 192.0.2.0/24, via: fd13::2}, {prefix: 2001:db8::/48}]}\nstatic_peers: ['tcp://[::1]:4242','udp://127.0.0.1:4242']\n"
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

	write("node.yml", "revocation: {required: false}\nroutes: {accept: [{prefix: 2001:db8::/48}, {prefix: 192.0.2.0/24, via: fd13::2}]}\nstatic_peers: ['udp://127.0.0.1:4242','tcp://[0:0:0:0:0:0:0:1]:4242','udp://127.0.0.1:4242']\n")
	same := c.reload(t.Context(), node, r)
	require.Empty(t, same.Restart)
	require.Empty(t, same.Failed)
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
	require.ElementsMatch(t, []string{"transport.listen", "routes", "static_peers", "revocation.required"}, report.Restart)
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
	opts, err := demo.NodeOptions(demo.NewHost(1), demo.NewHost(2))
	require.NoError(t, err)
	dir := t.TempDir()
	require.NoError(t, demo.WriteCredentials(dir, opts[0].Auth))
	path := filepath.Join(dir, "node.yml")
	physical, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	opts[1].Transport.TCP4 = physical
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
	original := fmt.Sprintf("revocation: {required: false}\ntransport: {listen: {}}\nstatic_peers: ['tcp://%s']\nforwards: [{direction: host_to_mesh, protocol: tcp, listen: '127.0.0.1:0', target: '[fd13::2]:80'}]\n", physical.Addr())
	require.NoError(t, os.WriteFile(path, []byte(original), 0o600))
	svc, err := Start(t.Context(), path, Options{})
	require.NoError(t, err)
	defer func() { require.NoError(t, svc.Close()) }()
	before, err := svc.Status(t.Context(), netip.Addr{})
	require.NoError(t, err)
	require.Len(t, before.Forwards, 1)
	require.NotZero(t, before.Forwards[0].Listen.Port())
	conn, err := net.DialTimeout("tcp", before.Forwards[0].Listen.String(), time.Second)
	require.NoError(t, err)
	defer conn.Close()
	require.NoError(t, conn.SetDeadline(time.Now().Add(10*time.Second)))
	for _, content := range []string{
		"forwards: [",
		strings.Replace(original, "target: '[fd13::2]:80'", "target: '[fd13::2]:81'", 1),
		original,
	} {
		require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
		report, err := svc.Reload(t.Context())
		require.NoError(t, err)
		switch content {
		case "forwards: [":
			require.NotEmpty(t, report.Failed)
		case original:
			require.Empty(t, report.Restart)
			require.Empty(t, report.Failed)
		default:
			require.Equal(t, []string{"forwards"}, report.Restart)
			require.Empty(t, report.Failed)
		}
		after, err := svc.Status(t.Context(), netip.Addr{})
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
}

func TestLocalCRLReloadTracksAcceptedFiles(t *testing.T) {
	root, cluster, err := demo.NewIssuers()
	require.NoError(t, err)
	opts, err := demo.NodeOptionsWithIssuers(root, cluster, demo.NewHost(1))
	require.NoError(t, err)
	dir := t.TempDir()
	require.NoError(t, demo.WriteCredentials(dir, opts[0].Auth))
	path := filepath.Join(dir, "node.yml")
	const base = "interface: {mode: none}\ntransport: {listen: {}}\nrevocation: {required: false, files: [%s]}\n"
	require.NoError(t, os.WriteFile(path, fmt.Appendf(nil, base, ""), 0o600))
	c, err := loadConfig(path, Options{})
	require.NoError(t, err)
	node, trust, err := c.prepare(t.Context(), true)
	require.NoError(t, err)
	defer node.Close()
	report := c.reload(t.Context(), node, trust)
	require.Contains(t, report.Unchanged, "revocation.files")
	now := time.Now().UTC().Truncate(time.Second)
	var lists [][]byte
	for i, ca := range []pki.Issuer{root, cluster} {
		der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(time.Hour)}, ca.Chain[0], ca.Signer)
		require.NoError(t, err)
		lists = append(lists, der)
		require.NoError(t, os.WriteFile(filepath.Join(dir, fmt.Sprintf("%d.der", i)), der, 0o600))
	}
	require.NoError(t, os.WriteFile(path, fmt.Appendf(nil, base, "0.der, 1.der"), 0o600))
	report = c.reload(t.Context(), node, trust)
	require.Empty(t, report.Failed)
	require.Contains(t, report.Applied, "revocation.files")
	require.Equal(t, lists, c.opts.Auth.CRLs)
	require.True(t, node.ControlStatus().Ready)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "invalid.der"), []byte("invalid"), 0o600))
	require.NoError(t, os.WriteFile(path, fmt.Appendf(nil, base, "invalid.der"), 0o600))
	report = c.reload(t.Context(), node, trust)
	require.Contains(t, strings.Join(report.Failed, " "), "revocation.files:")
	require.Equal(t, []string{"0.der", "1.der"}, c.Revocation.Files)
	require.Equal(t, lists, c.opts.Auth.CRLs)
	require.True(t, node.ControlStatus().Ready)
	leaf, err := x509.ParseCertificate(opts[0].Auth.Certificates.Node.Certificate[0])
	require.NoError(t, err)
	withdrawal, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(2), ThisUpdate: now, NextUpdate: now.Add(time.Hour), RevokedCertificateEntries: []x509.RevocationListEntry{{SerialNumber: leaf.SerialNumber, RevocationTime: now}}}, root.Chain[0], root.Signer)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "0.der"), withdrawal, 0o600))
	require.NoError(t, os.WriteFile(path, fmt.Appendf(nil, base, "0.der, 1.der"), 0o600))
	report = c.reload(t.Context(), node, trust)
	require.Empty(t, report.Failed)
	require.Contains(t, report.Applied, "revocation.files")
	require.False(t, node.ControlStatus().Ready)
	report = c.reload(t.Context(), node, trust)
	require.Contains(t, report.Unchanged, "revocation.files")
}
