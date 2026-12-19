package service

import (
	"bytes"
	"crypto/rand"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/examples/demo"
	"gopkg.d7z.net/waysplice/firewall"
	"gopkg.d7z.net/waysplice/internal/limits"
	"gopkg.d7z.net/waysplice/pki"

	"github.com/stretchr/testify/require"
)

func testProfile(t *testing.T, config string) *Profile {
	t.Helper()
	self := demo.NewHost(2)
	self.Groups = []string{"Ops"}
	options, err := demo.NodeOptions(self)
	require.NoError(t, err)
	files, err := demo.CredentialFiles(options[0].Auth)
	require.NoError(t, err)
	return &Profile{Config: []byte(config), Root: files["pki/root.pem"], Node: files["pki/node.pem"], Key: files["pki/node.key"], Grant: files["pki/grant.pem"]}
}

func TestProfileDeployment(t *testing.T) {
	p := testProfile(t, "firewall: {}\nstatic_peers: [tcp://192.0.2.1:4242]\nroutes: {accept: [{prefix: 192.0.2.0/24}]}\n")
	info, err := InspectProfile(t.Context(), p)
	require.NoError(t, err)
	require.Equal(t, []string{"Ops"}, info.Member.Groups)
	require.Equal(t, "10.13.0.2", info.Member.IPv4.String())
	require.Equal(t, []string{"tcp://192.0.2.1:4242"}, info.Entrypoints)
	require.NotNil(t, info.Firewall)
	require.Contains(t, info.Routes, netip.MustParsePrefix("192.0.2.0/24"))
	require.Len(t, info.Root, 64)
	require.NotEmpty(t, info.MTU)
	for _, bad := range []string{
		"pki: {key: /etc/secret}",
		"transport: {listen: {udp: ['0.0.0.0:53']}}",
		"interface: {route_table: 254}",
		"management: true",
		"trust: {deny_certificates: [file.pem]}",
		"interface: {mode: tun}\nforwards: [{direction: in, protocol: udp, listen: ':53', target: '127.0.0.1:5353'}]",
	} {
		p.Config = []byte(bad)
		_, err = InspectProfile(t.Context(), p)
		require.Error(t, err, bad)
	}
}

func TestArchivePreflight(t *testing.T) {
	p := &Profile{Config: []byte("{}"), Root: []byte("root"), Node: []byte("node"), Grant: []byte("grant")}
	require.ErrorContains(t, p.CheckArchiveSize(), profileKey)
	config, err := p.ExportTemplate(nil)
	require.NoError(t, err)
	p.Config = config
	p.Key = make([]byte, limits.Profile.Max-p.size())
	require.NoError(t, p.CheckArchiveSize())
	data, err := p.ExportArchive()
	require.NoError(t, err)
	restored, err := ReadProfile(bytes.NewReader(data))
	require.NoError(t, err)
	require.Equal(t, p.Key, restored.Key)
	rand.Read(p.Key)
	require.ErrorIs(t, p.CheckArchiveSize(), ErrProfileTooLarge)
	_, err = p.ExportArchive()
	require.ErrorIs(t, err, ErrProfileTooLarge)
}

func TestProfileInterfaceSelection(t *testing.T) {
	p := testProfile(t, "{}")
	for _, tt := range []struct{ config, mode string }{
		{"{}", ModeVPN},
		{"interface: {mode: tun}", ModeVPN},
		{"interface: {mode: external}", ModeVPN},
		{"interface: {mode: netstack}", ModeForward},
		{"forwards: [{direction: mesh_to_host, protocol: udp, listen: ':53', target: '127.0.0.1:5353'}]", ModeForward},
	} {
		p.Config = []byte(tt.config)
		info, err := InspectProfile(t.Context(), p)
		require.NoError(t, err)
		require.Equal(t, tt.mode, info.Mode)
	}
	p.Config = []byte("{}")
	p.Forwards = []ForwardRule{{Direction: ForwardHostToMesh, Protocol: "tcp", Listen: "127.0.0.1:0", Target: "10.13.0.1:80"}}
	info, err := InspectProfile(t.Context(), p)
	require.NoError(t, err)
	require.Equal(t, ModeForward, info.Mode)
	require.Equal(t, p.Forwards, info.Forwards)
	p.Mode, p.Forwards = ModeVPN, nil
	vpn, err := InspectProfile(t.Context(), p)
	require.NoError(t, err)
	require.Empty(t, info.StartupChanges(vpn))
}

func TestForwardDirectionAliases(t *testing.T) {
	p := testProfile(t, `forwards:
  - {direction: in, protocol: udp, listen: ':53', target: '127.0.0.1:5353'}
  - {direction: out, protocol: tcp, listen: '127.0.0.1:0', target: '10.13.0.1:80'}
`)
	info, err := InspectProfile(t.Context(), p)
	require.NoError(t, err)
	require.Len(t, info.Forwards, 2)
	require.Equal(t, ForwardMeshToHost, info.Forwards[0].Direction)
	require.Equal(t, ForwardHostToMesh, info.Forwards[1].Direction)
	config, err := p.ExportYAML()
	require.NoError(t, err)
	require.Contains(t, string(config), "direction: mesh_to_host")
	require.Contains(t, string(config), "direction: host_to_mesh")

	p.Config = append(p.Config, []byte("  - {direction: mesh_to_host, protocol: udp, listen: '10.13.0.2:53', target: '127.0.0.1:5353'}\n")...)
	_, err = InspectProfile(t.Context(), p)
	require.ErrorContains(t, err, "forwards[2].listen: duplicate")
}

func TestProfileReloadKeepsLastValidSnapshot(t *testing.T) {
	root, issuer, err := demo.NewIssuers()
	require.NoError(t, err)
	member := demo.NewHost(2)
	issue := func(group string) *Profile {
		t.Helper()
		member.Groups = []string{group}
		opts, err := demo.NodeOptionsWithIssuers(root, issuer, member)
		require.NoError(t, err)
		files, err := demo.CredentialFiles(opts[0].Auth)
		require.NoError(t, err)
		return &Profile{
			Mode: ModeForward, Config: []byte("transport: {listen: {}}"),
			Root: files["pki/root.pem"], Node: files["pki/node.pem"], Grant: files["pki/grant.pem"], Key: files["pki/node.key"],
		}
	}
	current := issue("Dev")
	password := "wrong"
	var requests int
	svc, err := Start(t.Context(), "", Options{
		Profile: func() *Profile { return current },
		KeyPassword: func() (string, error) {
			requests++
			return password, nil
		},
	})
	require.NoError(t, err)
	require.Zero(t, requests)
	defer func() { require.NoError(t, svc.Close()) }()
	next := issue("Ops")
	key, err := pki.ParseKeyPEM(next.Key, "")
	require.NoError(t, err)
	next.Key, err = pki.EncodeKeyPEM(key, "secret")
	require.NoError(t, err)
	next.Firewall = &firewall.Config{}
	incomplete := *next
	incomplete.Config = []byte("transport: {")
	current = &incomplete
	report, err := svc.Reload(t.Context())
	require.NoError(t, err)
	require.NotEmpty(t, report.Failed)
	status, err := svc.Status(t.Context(), netip.Addr{})
	require.NoError(t, err)
	require.Equal(t, []string{"Dev"}, status.Node.Groups)
	current = next
	report, err = svc.Reload(t.Context())
	require.NoError(t, err)
	require.Equal(t, 1, requests)
	require.Contains(t, strings.Join(report.Failed, " "), "credentials")
	require.Contains(t, report.Applied, "firewall")
	status, err = svc.Status(t.Context(), netip.Addr{})
	require.NoError(t, err)
	require.Equal(t, []string{"Dev"}, status.Node.Groups)

	password = "secret"
	report, err = svc.Reload(t.Context())
	require.NoError(t, err)
	require.Contains(t, report.Applied, "credentials")
	status, err = svc.Status(t.Context(), netip.Addr{})
	require.NoError(t, err)
	require.Equal(t, []string{"Ops"}, status.Node.Groups)
	equivalent := *next
	equivalent.Firewall = &firewall.Config{Inbound: []firewall.Rule{}}
	current = &equivalent
	report, err = svc.Reload(t.Context())
	require.NoError(t, err)
	require.Contains(t, report.Unchanged, "firewall")
}

func TestProfileOverrides(t *testing.T) {
	ctx := t.Context()
	p := testProfile(t, "transport: {listen: {}}\nstatic_peers: ['tcp://192.0.2.1:443']\nroutes: {accept: [{prefix: 192.0.2.0/24}]}\nfirewall: {}\n")
	base, err := InspectProfile(ctx, p)
	require.NoError(t, err)
	require.NotNil(t, base.Listen)
	require.Empty(t, base.Listen)
	p.Entrypoints = &[]string{}
	p.Imports = &waysplice.ImportedRoutes{}
	p.PathPolicy = &waysplice.PathPolicy{Default: waysplice.DirectOnly}
	p.DisableFirewall = true
	local, err := InspectProfile(ctx, p)
	require.NoError(t, err)
	require.Empty(t, local.Entrypoints)
	require.Empty(t, local.Imports)
	require.Nil(t, local.Firewall)
	require.Equal(t, waysplice.DirectOnly, local.PathPolicy.Default)
	require.Empty(t, base.StartupChanges(local))
	p.Config = append(p.Config, []byte("relay: true\n")...)
	updated, err := InspectProfile(ctx, p)
	require.NoError(t, err)
	require.Equal(t, []string{"relay"}, base.StartupChanges(updated))
	p.Entrypoints = &[]string{"udp://192.0.2.1:53"}
	_, err = InspectProfile(ctx, p)
	require.ErrorContains(t, err, "missing UDP listener")
	p.Entrypoints = nil
	p.DisableFirewall = false
	p.Firewall = &firewall.Config{Inbound: []firewall.Rule{{Proto: "any", Groups: []string{"Ops,Dev"}}}}
	_, err = p.ExportYAML()
	require.ErrorContains(t, err, "firewall.inbound[0]")
	p.Firewall = nil
	p.PathPolicy.Default = waysplice.RelayOnly
	_, err = p.ExportYAML()
	require.ErrorContains(t, err, "default")
	_, err = InspectProfile(ctx, p)
	require.ErrorContains(t, err, "default")
}

func TestArchiveReloadAndFileDefaults(t *testing.T) {
	ctx := t.Context()
	p := testProfile(t, "interface: {mode: netstack}\ntransport: {listen: {}}")
	path := filepath.Join(t.TempDir(), "office.waysplice")
	write := func() {
		data, err := p.ExportArchive()
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(path, data, 0o600))
	}
	write()
	require.NoError(t, Check(ctx, path, Options{}))
	svc, err := Start(ctx, path, Options{})
	require.NoError(t, err)
	defer func() { require.NoError(t, svc.Close()) }()
	require.NotNil(t, svc.config.Transport.Listen)
	require.Empty(t, svc.config.Transport.Listen.list())
	p.Firewall = &firewall.Config{}
	write()
	report, err := svc.Reload(ctx)
	require.NoError(t, err)
	require.Contains(t, report.Applied, "firewall")
	require.NoError(t, os.WriteFile(path, []byte("PK\x03\x04"), 0o600))
	report, err = svc.Reload(ctx)
	require.NoError(t, err)
	require.NotEmpty(t, report.Failed)
	status, err := svc.Status(ctx, netip.Addr{})
	require.NoError(t, err)
	require.NotNil(t, status.Node.Firewall)
	standalone, err := ReadProfile(strings.NewReader("{}"))
	require.NoError(t, err)
	p.Config = standalone.Config
	p.Firewall = nil
	info, err := InspectProfile(ctx, p)
	require.NoError(t, err)
	require.Equal(t, ModeForward, info.Mode)
	require.Len(t, info.Listen, 2)
	require.Equal(t, uint16(4242), info.Listen[0].Address.Port())
}

func TestProfileDenyPeersOrder(t *testing.T) {
	ctx := t.Context()
	p := testProfile(t, "{}")
	first := strings.Repeat("a", 64)
	second := strings.Repeat("b", 64)
	read := func(ids ...string) ProfileInfo {
		t.Helper()
		p.Config = []byte("trust: {deny_peers: [" + strings.Join(ids, ", ") + "]}")
		info, err := InspectProfile(ctx, p)
		require.NoError(t, err)
		return info
	}
	base := read(first, second)
	require.Empty(t, base.StartupChanges(read(second, first, second)))
	require.Equal(t, []string{"trust.deny_peers"}, base.StartupChanges(read(second)))
}
