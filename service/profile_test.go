package service

import (
	"bytes"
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
	"gopkg.d7z.net/waysplice/service/localapi"

	"github.com/stretchr/testify/require"
)

func testProfile(t *testing.T, config string) *Profile {
	t.Helper()
	self := demo.NewHost(2)
	self.Groups = []string{"Ops"}
	options, err := demo.NodeOptions(self)
	require.NoError(t, err)
	return profileWithCredentials(t, options[0].Auth, config)
}

func profileWithCredentials(t *testing.T, auth waysplice.AuthOptions, config string) *Profile {
	t.Helper()
	files, err := demo.CredentialFiles(auth)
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
	require.Nil(t, info.Firewall.Outbound)
	require.Contains(t, info.Routes, netip.MustParsePrefix("192.0.2.0/24"))
	require.Len(t, info.Root, 64)
	require.NotEmpty(t, info.MTU)
	for _, bad := range []string{
		"pki: {key: /etc/secret}",
		"interface: {mode: vpn}\ntransport: {listen: {udp: ['0.0.0.0:53']}}",
		"transport: {listen: {automatic: true, udp: ['0.0.0.0:0']}}",
		"interface: {route_table: 254}",
		"management: true",
		"trust: {deny_certificates: [file.pem]}",
		"trust: {deny_certificates: ['-----BEGIN CERTIFICATE-----']}",
		"interface: {mode: vpn}\nforwarding: {tcp_idle_timeout: -1s}",
		"forwarding: {udp_idle_timeout: -1s}",
		"interface: {mode: tun}\nforwards: [{direction: in, protocol: udp, listen: ':53', target: '127.0.0.1:5353'}]",
	} {
		p.Config = []byte(bad)
		_, err = InspectProfile(t.Context(), p)
		require.Error(t, err, bad)
	}
}

func TestUpstreamProfile(t *testing.T) {
	const entries = "static_peers: [tcp://192.0.2.1:443]\n"
	hub := waysplice.PeerID{3}
	p := testProfile(t, entries+"transport: {alpn: [&hub "+hub.String()+"]}\nupstream_peer: *hub")
	data, err := p.ExportTemplate(nil)
	require.NoError(t, err)
	p.Config = data
	info, err := InspectProfile(t.Context(), p)
	require.NoError(t, err)
	require.Equal(t, hub, info.Settings(NodeOverrides{}).UpstreamPeer)

	for _, id := range []string{info.Member.ID.String(), (waysplice.PeerID{}).String(), "abc", "null", "''", "[1, 2]"} {
		p.Config = []byte(entries + "upstream_peer: " + id)
		_, err := InspectProfile(t.Context(), p)
		require.ErrorContains(t, err, "upstream_peer", id)
	}
	p.Config = data
	p.Overrides.UpstreamPeer = &info.Member.ID
	_, err = p.ExportYAML()
	require.ErrorContains(t, err, "upstream_peer")
	_, err = p.ExportSigned()
	require.ErrorContains(t, err, "upstream_peer")
	p.Overrides.UpstreamPeer = nil
	for _, entries := range [][]string{nil, {"tcp://" + info.Member.IPv4.String() + ":443"}} {
		p.Entrypoints = &entries
		_, err = p.ExportYAML()
		require.ErrorContains(t, err, "static_peers")
	}
}

func TestProfileInterfaceSelection(t *testing.T) {
	p := testProfile(t, "{}")
	for _, tt := range []struct{ config, mode string }{
		{"{}", ModeForward},
		{"interface: {mode: vpn}", ModeVPN},
		{"interface: {mode: tun}", ModeVPN},
		{"interface: {mode: external}", ModeVPN},
		{"interface: {mode: netstack}", ModeForward},
	} {
		p.Config = []byte(tt.config)
		info, err := InspectProfile(t.Context(), p)
		require.NoError(t, err)
		require.Equal(t, tt.mode, info.Mode)
	}
	p.Config = []byte("forwards: [{direction: in, protocol: udp, listen: ':53', target: '127.0.0.1:5353'}]")
	info, err := InspectProfile(t.Context(), p)
	require.NoError(t, err)
	require.Len(t, info.Forwards, 1)
	require.Equal(t, ":53", info.Forwards[0].Listen)
	p.Mode = ModeForward
	p.Forwards = []ForwardRule{{Direction: ForwardHostToMesh, Protocol: "tcp", Listen: "127.0.0.1:0", Target: "10.13.0.1:80"}}
	info, err = InspectProfile(t.Context(), p)
	require.NoError(t, err)
	require.Equal(t, p.Forwards, info.Forwards)
	p.Forwards = nil
	info, err = InspectProfile(t.Context(), p)
	require.NoError(t, err)
	require.Empty(t, info.Forwards)
	p.Mode = ModeVPN
	vpn, err := InspectProfile(t.Context(), p)
	require.NoError(t, err)
	require.Equal(t, ModeVPN, vpn.Mode)
	require.Empty(t, vpn.Forwards)
}

func TestForwardDirectionAliases(t *testing.T) {
	p := testProfile(t, `forwards:
  - {direction: in, protocol: udp, listen: ':53', target: '127.0.0.1:5353', proxy_protocol: v2}
  - {direction: out, protocol: tcp, listen: '127.0.0.1:0', target: '10.13.0.1:80'}
`)
	info, err := InspectProfile(t.Context(), p)
	require.NoError(t, err)
	require.Len(t, info.Forwards, 2)
	require.Equal(t, ForwardMeshToHost, info.Forwards[0].Direction)
	require.Equal(t, "v2", string(info.Forwards[0].ProxyProtocol))
	require.Equal(t, ForwardHostToMesh, info.Forwards[1].Direction)
	config, err := p.ExportYAML()
	require.NoError(t, err)
	require.Contains(t, string(config), "direction: mesh_to_host")
	require.Contains(t, string(config), "direction: host_to_mesh")
	require.Equal(t, 1, bytes.Count(config, []byte("proxy_protocol: v2")))

	p.Config = append(p.Config, []byte("  - {direction: mesh_to_host, protocol: udp, listen: '10.13.0.2:53', target: '127.0.0.1:5353'}\n")...)
	_, err = InspectProfile(t.Context(), p)
	require.ErrorContains(t, err, "forwards[2].listen: duplicate")
}

func TestForwardProxyProtocolValidation(t *testing.T) {
	p := testProfile(t, "{}")
	for _, rule := range []string{
		"direction: in, protocol: udp, proxy_protocol: v1",
		"direction: mesh_to_host, protocol: tcp, proxy_protocol: v3",
		"direction: out, protocol: tcp, proxy_protocol: v1",
	} {
		p.Config = []byte("forwards: [{" + rule + ", listen: '10.13.0.2:80', target: '127.0.0.1:8080'}]")
		_, err := InspectProfile(t.Context(), p)
		require.ErrorContains(t, err, "forwards[0].proxy_protocol", rule)
		_, err = p.ExportTemplate(nil)
		require.ErrorContains(t, err, "forwards[0].proxy_protocol", rule)
	}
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
		return profileWithCredentials(t, opts[0].Auth, "transport: {listen: {}}")
	}
	current := issue("Dev")
	current.Overrides.KeepalivePeers = &[]netip.Addr{netip.MustParseAddr("10.13.0.3"), netip.MustParseAddr("fd13::3")}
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
	next.Overrides.KeepalivePeers = &[]netip.Addr{netip.MustParseAddr("fd13::3"), netip.MustParseAddr("10.13.0.3"), netip.MustParseAddr("10.13.0.3")}
	key, err := pki.ParseKeyPEM(next.Key, "")
	require.NoError(t, err)
	next.Key, err = pki.EncodeKeyPEM(key, "secret")
	require.NoError(t, err)
	next.Firewall = &firewall.Config{Outbound: []firewall.Rule{}}
	incomplete := *next
	incomplete.Config = []byte("transport: {")
	current = &incomplete
	report, err := svc.Reload(t.Context())
	require.NoError(t, err)
	require.NotEmpty(t, report.Failed)
	status, err := svc.Status(t.Context())
	require.NoError(t, err)
	require.Equal(t, []string{"Dev"}, status.Node.Groups)
	current = next
	report, err = svc.Reload(t.Context())
	require.NoError(t, err)
	require.Equal(t, 1, requests)
	require.Contains(t, strings.Join(report.Failed, " "), "credentials")
	require.Contains(t, report.Applied, "firewall")
	status, err = svc.Status(t.Context())
	require.NoError(t, err)
	require.Equal(t, []string{"Dev"}, status.Node.Groups)

	password = "secret"
	report, err = svc.Reload(t.Context())
	require.NoError(t, err)
	require.Contains(t, report.Applied, "credentials")
	require.Empty(t, report.Restart)
	status, err = svc.Status(t.Context())
	require.NoError(t, err)
	require.Equal(t, []string{"Ops"}, status.Node.Groups)
	equivalent := *next
	equivalent.Overrides.KeepalivePeers = nil
	equivalent.Firewall = &firewall.Config{Inbound: []firewall.Rule{}, Outbound: []firewall.Rule{}}
	current = &equivalent
	report, err = svc.Reload(t.Context())
	require.NoError(t, err)
	require.Contains(t, report.Unchanged, "firewall")
	require.Equal(t, []string{"keepalive_peers"}, report.Restart)
}

func TestProfileOverrides(t *testing.T) {
	ctx := t.Context()
	p := testProfile(t, `transport: {listen: {}}
static_peers: ['tcp://192.0.2.1:443']
keepalive_peers: [10.13.0.3, 'fd13::3']
routes: {accept: [{prefix: 192.0.2.0/24}]}
firewall: {}
`)
	base, err := InspectProfile(ctx, p)
	require.NoError(t, err)
	settings := base.Settings(NodeOverrides{})
	require.True(t, settings.Listen.DialOnly())
	require.Len(t, settings.KeepalivePeers, 2)
	p.Entrypoints = &[]string{}
	p.Imports = &waysplice.ImportedRoutes{}
	p.PathPolicy = &waysplice.PathPolicy{Default: waysplice.DirectOnly}
	p.Firewall = &firewall.Config{Outbound: []firewall.Rule{}}
	local, err := InspectProfile(ctx, p)
	require.NoError(t, err)
	require.Empty(t, local.Entrypoints)
	require.Empty(t, local.Imports)
	require.Equal(t, []firewall.Rule{}, local.Firewall.Outbound)
	require.Equal(t, waysplice.DirectOnly, local.PathPolicy.Default)
	require.Equal(t, settings, local.Settings(NodeOverrides{}))
	p.Overrides.KeepalivePeers = &[]netip.Addr{}
	p.Overrides.Relay = new(true)
	updated, err := InspectProfile(ctx, p)
	require.NoError(t, err)
	require.True(t, updated.Settings(NodeOverrides{}).Relay)
	require.Empty(t, updated.Settings(NodeOverrides{}).KeepalivePeers)
	for _, ip := range []string{"10.13.0.2", "fd13::2", "10.13.0.200", "192.0.2.2", "fe80::1", "::ffff:10.13.0.3"} {
		p.Overrides.KeepalivePeers = &[]netip.Addr{netip.MustParseAddr(ip)}
		_, err = InspectProfile(ctx, p)
		require.ErrorContains(t, err, "keepalive_peers", ip)
	}
	p.Overrides.KeepalivePeers = nil
	p.Entrypoints = &[]string{"udp://192.0.2.1:53"}
	_, err = InspectProfile(ctx, p)
	require.ErrorContains(t, err, "missing UDP listener")
	p.Entrypoints = nil
	p.Firewall = &firewall.Config{Inbound: []firewall.Rule{{Proto: "any", Groups: []string{"bad group"}}}}
	_, err = p.ExportYAML()
	require.ErrorContains(t, err, "firewall.inbound[0]")
	p.Firewall = nil
	p.PathPolicy.Default = waysplice.RelayOnly
	_, err = p.ExportYAML()
	require.ErrorContains(t, err, "default")
	_, err = InspectProfile(ctx, p)
	require.ErrorContains(t, err, "default")
}

func TestInlineReload(t *testing.T) {
	ctx := t.Context()
	p := testProfile(t, "interface: {mode: netstack}\ntransport: {listen: {}}")
	path := filepath.Join(t.TempDir(), "office.yml")
	write := func() {
		data, err := p.ExportYAML()
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(path, data, 0o600))
	}
	write()
	require.NoError(t, Check(ctx, path, Options{}))
	svc, err := Start(ctx, path, Options{})
	require.NoError(t, err)
	defer func() { require.NoError(t, svc.Close()) }()
	require.True(t, svc.config.Transport.Listen.DialOnly())
	originalRoot := p.Root
	p.Root = testProfile(t, "{}").Root
	write()
	report, err := svc.Reload(ctx)
	require.NoError(t, err)
	require.Equal(t, []string{"pki.root_ca"}, report.Restart)
	require.Error(t, Check(ctx, path, Options{}))
	p.Root = originalRoot
	p.Firewall = &firewall.Config{Outbound: []firewall.Rule{}}
	write()
	report, err = svc.Reload(ctx)
	require.NoError(t, err)
	require.Empty(t, report.Restart)
	require.Contains(t, report.Unchanged, "credentials")
	require.Contains(t, report.Applied, "firewall")
	require.NoError(t, os.WriteFile(path, []byte("pki: {"), 0o600))
	report, err = svc.Reload(ctx)
	require.NoError(t, err)
	require.NotEmpty(t, report.Failed)
	status, err := svc.Status(ctx)
	require.NoError(t, err)
	require.False(t, status.Node.Firewall.DefaultOutbound)
}

func TestDeploymentInspection(t *testing.T) {
	host := demo.NewHost(2)
	host.AnycastIPs = []netip.Addr{netip.MustParseAddr("10.13.0.200"), netip.MustParseAddr("10.13.0.201")}
	opts, err := demo.NodeOptions(host)
	require.NoError(t, err)
	auth := opts[0].Auth
	cluster, err := pki.ReadClusterCA(auth.ClusterCA)
	require.NoError(t, err)
	p := profileWithCredentials(t, auth, "anycast_ips: [10.13.0.201, 10.13.0.200, 10.13.0.201]\n")
	ctx := t.Context()
	plain, err := InspectProfile(ctx, p)
	require.NoError(t, err)
	require.Equal(t, host.AnycastIPs, plain.AnycastIPs)
	require.Len(t, plain.Settings(NodeOverrides{}).Announcements.AnycastIPs, 3)
	key, err := pki.ParseKeyPEM(p.Key, "")
	require.NoError(t, err)
	p.Key, err = pki.EncodeKeyPEM(key, "secret")
	require.NoError(t, err)
	locked, err := InspectProfile(ctx, p)
	require.NoError(t, err)
	require.Equal(t, plain, locked)
	require.Error(t, Check(ctx, "", Options{Profile: func() *Profile { return p }}))
	p.Key = nil
	public, err := InspectTemplate(p, cluster, plain.Member)
	require.NoError(t, err)
	require.Equal(t, plain, public)
	p.Key = []byte("-----BEGIN ENCRYPTED PRIVATE KEY-----\nbroken")
	_, err = InspectProfile(ctx, p)
	require.ErrorContains(t, err, "pki.key")
}

func TestTemplateDenyList(t *testing.T) {
	inherited, local := waysplice.PeerID{1}, waysplice.PeerID{2}
	p := testProfile(t, "trust: {deny_peers: ['"+inherited.String()+"']}\n")
	p.Overrides.DenyPeers = []waysplice.PeerID{inherited, local}
	p.Overrides.DenyCertificates = []string{string(p.Node), strings.ReplaceAll(string(p.Node), "\n", "\r\n")}
	peers := []waysplice.PeerID{inherited, local}
	certs := []string{string(p.Node)}
	for _, tc := range []struct {
		replace *DenyList
		want    DenyList
	}{
		{nil, DenyList{DenyPeers: peers, DenyCertificates: certs}},
		{&DenyList{DenyPeers: []waysplice.PeerID{local}}, DenyList{DenyPeers: []waysplice.PeerID{local}, DenyCertificates: certs}},
		{&DenyList{DenyPeers: []waysplice.PeerID{}}, DenyList{DenyCertificates: certs}},
		{&DenyList{DenyCertificates: []string{}}, DenyList{DenyPeers: peers}},
		{&DenyList{DenyCertificates: []string{string(p.Root)}}, DenyList{DenyPeers: peers, DenyCertificates: []string{string(p.Root)}}},
	} {
		data, err := p.ExportTemplate(tc.replace)
		require.NoError(t, err)
		config, err := decodeSettings("", bytes.NewReader(data))
		require.NoError(t, err)
		require.Equal(t, tc.want, config.Trust)
	}
}

func TestPhysicalListenerModes(t *testing.T) {
	p := testProfile(t, "transport: {listen: {}}")
	p.Mode = ModeForward
	loopback := netip.MustParseAddrPort("127.0.0.1:0")
	for _, test := range []struct {
		name   string
		listen ListenerConfig
	}{
		{"automatic", ListenerConfig{Automatic: true}},
		{"dial only", ListenerConfig{}},
		{"bound", ListenerConfig{Endpoints: Endpoints{TCP: []netip.AddrPort{loopback}, UDP: []netip.AddrPort{loopback}}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			p.Overrides.Listen = &test.listen
			service, err := Start(t.Context(), "", Options{Profile: func() *Profile { return p }})
			require.NoError(t, err)
			defer func() { require.NoError(t, service.Close()) }()
			snapshot, err := service.Status(t.Context())
			require.NoError(t, err)
			if test.listen.Automatic {
				require.NotEmpty(t, snapshot.Listeners)
			} else {
				require.Len(t, snapshot.Listeners, len(test.listen.List()))
			}
			for _, ep := range snapshot.Listeners {
				require.NotZero(t, ep.Address.Port())
				if test.listen.Automatic {
					require.Equal(t, "udp", ep.Network)
				} else {
					require.Equal(t, loopback.Addr(), ep.Address.Addr())
				}
			}
			data, err := p.ExportTemplate(nil)
			require.NoError(t, err)
			exported := *p
			exported.Config, exported.Overrides = data, NodeOverrides{}
			info, err := InspectProfile(t.Context(), &exported)
			require.NoError(t, err)
			require.Equal(t, &test.listen, info.Settings(NodeOverrides{}).Listen)
		})
	}
	p.Entrypoints = &[]string{"udp://[2001:db8::1]:4242"}
	p.Overrides.Listen = &ListenerConfig{Endpoints: Endpoints{UDP: []netip.AddrPort{loopback}}}
	_, err := InspectProfile(t.Context(), p)
	require.ErrorContains(t, err, "missing UDP listener")
	p.Overrides.Listen = &ListenerConfig{Endpoints: Endpoints{UDP: []netip.AddrPort{loopback, loopback}}}
	_, err = InspectProfile(t.Context(), p)
	require.ErrorContains(t, err, "duplicate udp4")
}

func TestRestrictMemberTemplate(t *testing.T) {
	data := []byte(`transport: {listen: {tcp: ["127.0.0.1:0"]}}
routes: {advertise: [192.0.2.0/25, 192.0.2.128/25]}
anycast_ips: [10.13.0.200, 10.13.0.201]
forwards:
  - {direction: in, protocol: tcp, listen: "10.13.0.200:80", target: "127.0.0.1:8080", proxy_protocol: v1}
  - {direction: in, protocol: udp, listen: "10.13.0.201:53", target: "127.0.0.1:5353"}
`)
	_, ca, err := demo.NewIssuers()
	require.NoError(t, err)
	cluster, err := pki.ReadClusterCA(ca.Chain[0])
	require.NoError(t, err)
	member := pki.Identity{
		ID: waysplice.PeerID{1}, Addresses: pki.Addresses{IPv4: netip.MustParseAddr("10.13.0.2"), IPv6: netip.MustParseAddr("fd13::2")},
		Scope: pki.Scope{Network: cluster.Network(), RoutedPrefixes: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/25")}, AnycastIPs: []netip.Addr{netip.MustParseAddr("10.13.0.200")}},
	}
	draft, err := InspectClusterTemplate(data, cluster)
	require.NoError(t, err)
	require.NoError(t, draft.ValidateForwards(draft.Forwards))
	require.Empty(t, draft.Member)
	_, err = InspectTemplate(&Profile{Config: data}, cluster, member)
	require.ErrorContains(t, err, "outside local grant")
	next, removed, err := RestrictTemplate(data, member)
	require.NoError(t, err)
	require.Equal(t, []string{"192.0.2.128/25", "10.13.0.201", "udp://10.13.0.201:53 → 127.0.0.1:5353"}, removed)
	info, err := InspectTemplate(&Profile{Config: next}, cluster, member)
	require.NoError(t, err)
	settings := info.Settings(NodeOverrides{})
	require.Equal(t, member.RoutedPrefixes, settings.Announcements.Prefixes)
	require.Equal(t, member.AnycastIPs, info.AnycastIPs)
	require.Len(t, info.Forwards, 1)
	require.Equal(t, "10.13.0.200:80", info.Forwards[0].Listen)
	require.Equal(t, "v1", string(info.Forwards[0].ProxyProtocol))
	require.Len(t, settings.Listen.TCP, 1)
}

func TestClusterTemplateScope(t *testing.T) {
	_, ca, err := demo.NewIssuers()
	require.NoError(t, err)
	cluster, err := pki.ReadClusterCA(ca.Chain[0])
	require.NoError(t, err)
	data := []byte(`routes:
  accept: [{prefix: 192.0.2.0/24, via: 10.13.0.1}]
forwards:
  - {direction: in, protocol: tcp, listen: "10.13.0.8:80", target: "127.0.0.1:8080"}
`)
	draft, err := InspectClusterTemplate(data, cluster)
	require.NoError(t, err)
	require.NoError(t, draft.ValidateForwards(draft.Forwards))
	_, err = InspectClusterTemplate(bytes.ReplaceAll(data, []byte("via: 10.13.0.1"), []byte("via: 10.13.0.8")), cluster)
	require.ErrorContains(t, err, "10.13.0.8")
	_, err = InspectClusterTemplate(append(data, []byte("path_policy: {peers: {10.13.0.8: relay-only}}\n")...), cluster)
	require.ErrorContains(t, err, "10.13.0.8")
	_, err = InspectClusterTemplate([]byte("path_policy: {peers: {10.13.0.1: relay-only}}\nroutes: {accept: [{prefix: 192.0.2.0/24, via: 'fd13::1'}]}"), cluster)
	require.NoError(t, err)
	member := pki.Identity{ID: pki.PeerID{1}, Addresses: pki.Addresses{IPv4: netip.MustParseAddr("10.13.0.8"), IPv6: netip.MustParseAddr("fd13::8")}, Scope: pki.Scope{Network: cluster.Network()}}
	_, err = InspectTemplate(&Profile{Config: data}, cluster, member)
	require.NoError(t, err)
	pinned := []byte("static_peers: [udp://192.0.2.1:4242, 'tcp://[2001:db8::1]:443']\nupstream_peer: " + member.ID.String())
	template, err := InspectClusterTemplate(pinned, cluster)
	require.NoError(t, err)
	require.Equal(t, member.ID, template.Settings(NodeOverrides{}).UpstreamPeer)
	_, err = InspectTemplate(&Profile{Config: pinned}, cluster, member)
	require.ErrorContains(t, err, "upstream_peer")
	member.IPv4 = netip.MustParseAddr("10.13.0.9")
	_, err = InspectTemplate(&Profile{Config: data}, cluster, member)
	require.ErrorContains(t, err, "10.13.0.8")
	for _, raw := range []string{"pki: {key: key.pem}", "interface: {name: tun1}", "management: true", "anycast_ips: [10.13.0.7]", "routes: {advertise: [10.13.0.8/24]}"} {
		_, err := InspectClusterTemplate([]byte(raw), cluster)
		require.Error(t, err, raw)
	}
}

func TestYAMLDelivery(t *testing.T) {
	p := testProfile(t, "interface: {mode: vpn}\ntransport: {listen: {automatic: true}}")
	full, err := p.ExportYAML()
	require.NoError(t, err)
	require.Contains(t, string(full), "key: |\n")
	for _, data := range [][]byte{full, bytes.ReplaceAll(full, []byte("\n"), []byte("\r\n")), bytes.ReplaceAll(full, []byte(": |\n"), []byte(": |-\n"))} {
		got, err := ReadProfile(bytes.NewReader(data))
		require.NoError(t, err)
		require.Equal(t, p.Key, got.Key)
		require.NotContains(t, string(got.Config), "BEGIN")
		info, err := InspectProfile(t.Context(), got)
		require.NoError(t, err)
		require.Equal(t, ModeVPN, info.Mode)
		require.True(t, info.Settings(NodeOverrides{}).Listen.Automatic)
	}
	signed, err := p.ExportSigned()
	require.NoError(t, err)
	received, err := ReadProfile(bytes.NewReader(signed))
	require.NoError(t, err)
	require.Nil(t, received.Key)
	require.Equal(t, p.Root, received.Root)
	require.NotEmpty(t, received.Config)
	p.Root, p.Config = nil, nil
	replacement, err := p.ExportSigned()
	require.NoError(t, err)
	got, err := ReadProfile(bytes.NewReader(replacement))
	require.NoError(t, err)
	require.Equal(t, &Profile{Node: p.Node, Grant: p.Grant}, got)
	for _, setting := range []string{"relay: false", "firewall: {}", "transport: {listen: {}}"} {
		got, err = ReadProfile(bytes.NewReader(append(replacement, setting...)))
		require.NoError(t, err)
		require.NotEmpty(t, got.Config, setting)
	}
	_, err = ReadProfile(strings.NewReader("pki: {key: pki/node.key}"))
	require.ErrorContains(t, err, "inline PEM")
	_, err = ReadProfile(strings.NewReader("pki:\n  key: |\n    invalid\n"))
	require.ErrorContains(t, err, "expected PEM block")
}

func TestYAMLSizeIncludesFormatting(t *testing.T) {
	p := testProfile(t, "")
	var set deploymentCredentials
	require.NoError(t, set.readMember(p))
	const peer = "'udp://[2001:0db8:0000:0000:0000:0000:0000:0001]:4242',"
	n := (limits.Profile.Max - p.size() - 32) / len(peer)
	p.Config = []byte("static_peers: [" + strings.Repeat(peer, n) + "]")
	require.Less(t, p.size(), limits.Profile.Max)
	_, err := p.ExportYAML()
	require.ErrorIs(t, err, ErrProfileTooLarge)
	p.Key = nil
	_, err = InspectTemplate(p, set.cluster, set.identity)
	require.ErrorIs(t, err, ErrProfileTooLarge)
	_, err = ReadProfile(strings.NewReader(strings.Repeat(" ", limits.Profile.Max+1)))
	require.ErrorIs(t, err, ErrProfileTooLarge)
}

func TestPrivateKeyCannotBeSharedWithPublicSettings(t *testing.T) {
	p := testProfile(t, "{}")
	data, err := p.ExportYAML()
	require.NoError(t, err)
	data = bytes.Replace(data, []byte("key: |"), []byte("key: &secret |"), 1)
	data = append(data, "transport: {alpn: [*secret]}\n"...)
	path := filepath.Join(t.TempDir(), "node.yml")
	require.NoError(t, os.WriteFile(path, data, 0o600))
	_, err = ReadProfile(bytes.NewReader(data))
	require.ErrorContains(t, err, "pki.key")
	public, err := ExportConfig(path, false)
	require.ErrorContains(t, err, "pki.key")
	require.Empty(t, public)
	require.ErrorContains(t, Check(t.Context(), path, Options{}), "pki.key")

	p.Node = p.Key
	public, err = p.ExportSigned()
	require.ErrorContains(t, err, "pki.cert")
	require.Empty(t, public)
}

func TestChaosInlineCredentialReload(t *testing.T) {
	ctx := t.Context()
	root, issuer, err := demo.NewIssuers()
	require.NoError(t, err)
	dir := t.TempDir()
	path := filepath.Join(dir, "node.yml")
	self := demo.NewHost(1)
	issue := func(group string) waysplice.AuthOptions {
		t.Helper()
		self.Groups = []string{group}
		opts, err := demo.NodeOptionsWithIssuers(root, issuer, self)
		require.NoError(t, err)
		return opts[0].Auth
	}
	const config = "transport: {listen: {}}\n"
	require.NoError(t, demo.WriteCredentials(dir, issue("Dev")))
	require.NoError(t, os.WriteFile(path, []byte(config), 0o600))
	original, err := ExportConfig(path, true)
	require.NoError(t, err)
	next, err := profileWithCredentials(t, issue("Ops"), config).ExportYAML()
	require.NoError(t, err)
	svc, err := Start(ctx, path, Options{})
	require.NoError(t, err)
	defer func() { require.NoError(t, svc.Close()) }()
	reload := func(data []byte, want string) localapi.Report {
		t.Helper()
		require.NoError(t, os.WriteFile(path, data, 0o600))
		report, err := svc.Reload(ctx)
		require.NoError(t, err)
		require.Empty(t, report.Restart)
		status, err := svc.Status(ctx)
		require.NoError(t, err)
		require.Equal(t, []string{want}, status.Node.Groups)
		return report
	}
	require.Contains(t, reload(original, "Dev").Unchanged, "credentials")
	for _, data := range [][]byte{
		[]byte("pki: {"),
		bytes.Replace(next, []byte("-----BEGIN PRIVATE KEY-----"), []byte("-----BEGIN PRIVATE KEY-----\n        secret-must-stay-private"), 1),
		bytes.Replace(next, []byte("-----END CERTIFICATE-----"), []byte("broken"), 1),
	} {
		r := reload(data, "Dev")
		require.NotEmpty(t, r.Failed)
		require.NotContains(t, strings.Join(r.Failed, " "), "secret-must-stay-private")
	}
	require.Contains(t, reload(next, "Ops").Applied, "credentials")
	require.Contains(t, reload(bytes.ReplaceAll(next, []byte("\n"), []byte("\r\n")), "Ops").Unchanged, "credentials")
	require.Contains(t, reload(original, "Dev").Applied, "credentials")
}

func TestExportInlineDenyList(t *testing.T) {
	ctx := t.Context()
	opts, err := demo.NodeOptions(demo.NewHost(2))
	require.NoError(t, err)
	dir := t.TempDir()
	require.NoError(t, demo.WriteCredentials(dir, opts[0].Auth))
	path := filepath.Join(dir, "node.yml")
	require.NoError(t, os.WriteFile(path, []byte("transport: {listen: {}}\ntrust: {deny_certificates: [pki/node.pem]}"), 0o600))
	data, err := ExportConfig(path, true)
	require.NoError(t, err)
	other := filepath.Join(t.TempDir(), "other.yml")
	require.NoError(t, os.WriteFile(other, data, 0o600))
	require.NoError(t, Check(ctx, other, Options{}))
	svc, err := Start(ctx, other, Options{})
	require.NoError(t, err)
	defer func() { require.NoError(t, svc.Close()) }()
	before, err := svc.Status(ctx)
	require.NoError(t, err)
	require.False(t, before.Node.Ready)
	require.NoError(t, os.WriteFile(path, []byte("transport: {listen: {}}"), 0o600))
	allowed, err := ExportConfig(path, true)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(other, allowed, 0o600))
	report, err := svc.Reload(ctx)
	require.NoError(t, err)
	require.Contains(t, report.Applied, "trust")
	after, err := svc.Status(ctx)
	require.NoError(t, err)
	require.True(t, after.Node.Ready)
	p, err := ReadProfile(bytes.NewReader(data))
	require.NoError(t, err)
	info, err := InspectProfile(ctx, p)
	require.NoError(t, err)
	require.Equal(t, []string{string(p.Node)}, info.Settings(NodeOverrides{}).DenyCertificates)
	client, err := Start(ctx, "", Options{Profile: func() *Profile { return p }})
	require.NoError(t, err)
	defer func() { require.NoError(t, client.Close()) }()
	blocked, err := client.Status(ctx)
	require.NoError(t, err)
	require.False(t, blocked.Node.Ready)
	require.Equal(t, 1, blocked.DeniedCertificates)
}
