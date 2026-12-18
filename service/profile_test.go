package service

import (
	"net/netip"
	"testing"

	"gopkg.d7z.net/waysplice/examples/demo"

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
	for _, bad := range []string{"pki: {key: /etc/secret}", "transport: {listen: {udp: ['0.0.0.0:53']}}", "interface: {route_table: 254}", "management: true", "trust: {deny_certificates: [file.pem]}", "interface: {mode: tun}\nforwards: [{}]"} {
		p.Config = []byte(bad)
		_, err = InspectProfile(t.Context(), p)
		require.Error(t, err, bad)
	}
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
	p.Forwards = []ForwardRule{{Direction: "host_to_mesh", Protocol: "tcp", Listen: "127.0.0.1:0", Target: "10.13.0.1:80"}}
	info, err := InspectProfile(t.Context(), p)
	require.NoError(t, err)
	require.Equal(t, ModeForward, info.Mode)
	require.Equal(t, p.Forwards, info.Forwards)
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
	svc, err := Start(t.Context(), "", Options{Profile: func() *Profile { return current }})
	require.NoError(t, err)
	defer func() { require.NoError(t, svc.Close()) }()
	next := issue("Ops")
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
	require.Contains(t, report.Applied, "credentials")
	status, err = svc.Status(t.Context(), netip.Addr{})
	require.NoError(t, err)
	require.Equal(t, []string{"Ops"}, status.Node.Groups)
}
