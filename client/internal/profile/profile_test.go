package profile

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/client/internal/i18n"
	"gopkg.d7z.net/waysplice/client/internal/workspace"
	"gopkg.d7z.net/waysplice/examples/demo"
	"gopkg.d7z.net/waysplice/firewall"
	"gopkg.d7z.net/waysplice/pki"
	"gopkg.d7z.net/waysplice/service"

	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"
)

func deploymentFiles(t *testing.T) map[string][]byte {
	t.Helper()
	opts, err := demo.NodeOptions(demo.NewHost(2))
	require.NoError(t, err)
	files, err := demo.CredentialFiles(opts[0].Auth)
	require.NoError(t, err)
	return files
}

func deploymentYAML(t *testing.T, files map[string][]byte) *bytes.Reader {
	t.Helper()
	settings := files["node.yml"]
	fields := make(map[string]string)
	for name, key := range map[string]string{"pki/root.pem": "root_ca", "pki/node.pem": "cert", "pki/grant.pem": "grant", "pki/node.key": "key"} {
		if data := files[name]; len(data) > 0 {
			fields[key] = string(data)
		}
	}
	header, err := yaml.Marshal(map[string]any{"pki": fields})
	require.NoError(t, err)
	return bytes.NewReader(append(header, settings...))
}

func TestEnrollmentAndReplacement(t *testing.T) {
	pending, err := NewRequest("开发网络", "ed25519", "")
	require.NoError(t, err)
	store := Store{Dir: t.TempDir()}
	pending.Group = "研发"
	require.NoError(t, store.Save(&pending))
	entries, err := store.Load(t.Context())
	require.NoError(t, err)
	require.Len(t, entries, 1)
	request, _ := pem.Decode(entries[0].CSR)
	csr, err := x509.ParseCertificateRequest(request.Bytes)
	require.NoError(t, err)
	require.NoError(t, csr.CheckSignature())
	require.Equal(t, fmt.Sprintf("%x", sha256.Sum256(csr.RawSubjectPublicKeyInfo)), pending.RequestFingerprint())
	root, issuer, err := demo.NewIssuers()
	require.NoError(t, err)
	member := demo.NewHost(2)
	grant, err := demo.GrantProfile(csr.PublicKey, member.IPv4, member.IPv6, nil)
	require.NoError(t, err)
	encode := func(c *x509.Certificate) []byte {
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
	}
	sign := func(group string) map[string][]byte {
		grant.Groups = []string{group}
		signed, e := issuer.IssueGrant(csr, grant)
		require.NoError(t, e)
		cert, e := root.IssueNode(csr, grant.PublicKeyHash, grant.NotBefore, grant.NotAfter)
		require.NoError(t, e)
		return map[string][]byte{"pki/node.pem": encode(cert), "pki/grant.pem": append(encode(signed), encode(issuer.Chain[0])...)}
	}
	files := sign("Dev")
	files["pki/root.pem"] = encode(root.Chain[0])
	files["node.yml"] = []byte("interface: {mode: vpn}\ntransport: {listen: {automatic: true}}\n")
	rec, err := Import(t.Context(), deploymentYAML(t, files), &entries[0])
	require.NoError(t, err)
	require.Empty(t, rec.CSR)
	require.Equal(t, pending.ID, rec.ID)
	require.Equal(t, pending.Profile.Key, rec.Profile.Key)
	require.Equal(t, []string{"Dev"}, rec.Info.Member.Groups)
	same := rec
	same.Profile.Node = bytes.ReplaceAll(rec.Profile.Node, []byte("\n"), []byte("\r\n"))
	same.Profile.Grant = bytes.TrimSpace(rec.Profile.Grant)
	require.Equal(t, SaveOnly, rec.ChangeTo(same))
	require.False(t, rec.Edited(same))
	rec.DNS = DNS{Servers: []string{"10.13.0.200"}, Search: []string{"corp.example"}}
	rec.Profile.Mode = service.ModeForward
	rec.Profile.Forwards = []service.ForwardRule{{Direction: "mesh_to_host", Protocol: "udp", Listen: ":53", Target: "127.0.0.1:5353"}}
	replacement := sign("Ops")
	replacement["pki/root.pem"] = bytes.ReplaceAll(rec.Profile.Root, []byte("\n"), []byte("\r\n"))
	next, err := Import(t.Context(), deploymentYAML(t, replacement), &rec)
	require.NoError(t, err)
	require.Equal(t, []string{"Ops"}, next.Info.Member.Groups)
	require.Equal(t, rec.DNS, next.DNS)
	require.Equal(t, rec.Profile.Forwards, next.Info.Forwards)
	require.Equal(t, service.ModeForward, next.Info.Mode)
	require.Equal(t, rec.Profile.Root, next.Profile.Root)
	require.NoError(t, store.Save(&next))
	loaded, err := store.Load(t.Context())
	require.NoError(t, err)
	require.Equal(t, []string{"Ops"}, loaded[0].Info.Member.Groups)
	require.Equal(t, pending.Group, loaded[0].Group)
	data, err := loaded[0].Deployment().ExportYAML()
	require.NoError(t, err)
	require.NotContains(t, string(data), pending.Group)
	files["node.yml"] = []byte("relay: true")
	_, err = Import(t.Context(), deploymentYAML(t, files), &next)
	require.ErrorIs(t, err, i18n.Problem{Code: "error.configChanged"})
	require.NoError(t, store.Delete(next))
	loaded, err = store.Load(t.Context())
	require.NoError(t, err)
	require.Empty(t, loaded)
}

func TestImportBoundariesAndStoreRecovery(t *testing.T) {
	opts, err := demo.NodeOptions(demo.NewHost(1))
	require.NoError(t, err)
	files, err := demo.CredentialFiles(opts[0].Auth)
	require.NoError(t, err)
	rec, err := Import(t.Context(), deploymentYAML(t, files), nil)
	require.NoError(t, err)
	require.Equal(t, "demo", rec.Name)
	store := Store{Dir: t.TempDir()}
	rec.Name = strings.Repeat("a", 128)
	require.NoError(t, store.Save(&rec))
	broken, err := NewRequest("broken", "p256", "")
	require.NoError(t, err)
	require.NoError(t, store.Save(&broken))
	keyFile := filepath.Join(store.Dir, "networks", broken.ID, "pki", "node.key")
	require.NoError(t, os.WriteFile(keyFile, []byte("!"), 0o600))
	records, err := store.Load(t.Context())
	require.Error(t, err)
	require.Len(t, records, 1)
	require.Equal(t, rec.ID, records[0].ID)
	require.Equal(t, rec.Name, records[0].Name)
	for _, input := range []string{"pki: {}", "pki: {key: ''}", "pki: null", "null"} {
		_, err = rec.Update(t.Context(), strings.NewReader(input))
		require.Error(t, err, input)
	}
	_, err = rec.Update(t.Context(), deploymentYAML(t, map[string][]byte{"node.yml": rec.Profile.Config, "pki/node.key": rec.Profile.Key}))
	require.ErrorIs(t, err, i18n.Problem{Code: "error.missing", Value: "pki/root.pem"})
	files["pki/node.key"] = broken.Profile.Key
	_, err = rec.Update(t.Context(), deploymentYAML(t, files))
	require.ErrorIs(t, err, i18n.Problem{Code: "error.keyChanged"})
	wrong := rec
	wrong.Profile.Key = broken.Profile.Key
	require.NoError(t, os.WriteFile(keyFile, rec.Profile.Key, 0o600))
	records, err = store.Load(t.Context())
	require.ErrorIs(t, err, i18n.Problem{Code: "error.keyMismatch"})
	require.Len(t, records, 1)
	require.Equal(t, rec.ID, records[0].ID)
	_, err = Import(t.Context(), deploymentYAML(t, map[string][]byte{"pki/node.pem": rec.Profile.Node, "pki/grant.pem": rec.Profile.Grant}), &wrong)
	require.ErrorContains(t, err, "match")
}

func TestLocalNetworkSettings(t *testing.T) {
	files := deploymentFiles(t)
	files["node.yml"] = []byte("forwards: [{direction: out, protocol: tcp, listen: '127.0.0.1:0', target: '[fd13::3]:80'}]")
	rec, err := Import(t.Context(), deploymentYAML(t, files), nil)
	require.NoError(t, err)
	require.Equal(t, service.ModeForward, rec.Profile.Mode)
	require.Len(t, rec.Profile.Forwards, 1)
	require.Equal(t, "host_to_mesh", rec.Profile.Forwards[0].Direction)
	rec.Profile.Forwards[0].Listen = "127.0.0.1:9000"
	rec.Profile.Mode = service.ModeVPN
	rec.DNS = DNS{Servers: []string{"fd13:0::3", "10.13.0.200", "fd13::3"}, Search: []string{"Corp.Example.", "apps.example", "corp.example"}}
	require.NoError(t, rec.Inspect(t.Context()))
	require.Equal(t, []string{"fd13::3", "10.13.0.200"}, rec.DNS.Servers)
	require.Equal(t, []string{"corp.example", "apps.example"}, rec.DNS.Search)
	require.Empty(t, rec.Deployment().Forwards)
	require.NotContains(t, string(rec.Profile.Config), "PRIVATE KEY")
	store := Store{Dir: t.TempDir()}
	require.NoError(t, store.Save(&rec))
	loaded, err := store.Load(t.Context())
	require.NoError(t, err)
	require.Len(t, loaded, 1)
	r := loaded[0]
	require.Equal(t, rec.DNS, r.DNS)
	edited := r
	edited.Profile.Forwards = nil
	require.Equal(t, SaveOnly, r.ChangeTo(edited))
	edited.DNS = DNS{Servers: []string{"10.13.0.201"}, Search: []string{"corp.example"}}
	require.Equal(t, Reconnect, r.ChangeTo(edited))
	r.Profile.Mode = service.ModeForward
	require.Equal(t, Reconnect, rec.ChangeTo(r))
	edited.Profile.Mode = service.ModeForward
	require.Equal(t, Reconnect, r.ChangeTo(edited))
	edited.Profile.Forwards = r.Profile.Forwards
	require.Equal(t, SaveOnly, r.ChangeTo(edited))
	require.NoError(t, r.Inspect(t.Context()))
	require.Equal(t, "127.0.0.1:9000", r.Info.Forwards[0].Listen)
	r.Profile.Forwards = nil
	require.NoError(t, r.Inspect(t.Context()))
	require.Empty(t, r.Info.Forwards)
	imported, err := ImportProfile(t.Context(), *r.Deployment(), nil)
	require.NoError(t, err)
	require.Empty(t, imported.Base.Forwards)
	require.Equal(t, SaveOnly, r.ChangeTo(imported))
}

func TestVPNRetainsForwardSettings(t *testing.T) {
	files := deploymentFiles(t)
	files["node.yml"] = []byte("interface: {mode: tun}\nforwarding: {tcp_idle_timeout: 30m}")
	r, err := Import(t.Context(), deploymentYAML(t, files), nil)
	require.NoError(t, err)
	require.Equal(t, 30*time.Minute, r.Settings().Forwarding.TCPIdleTimeout)
	original := r
	r.Profile.Overrides.Forwarding = &service.Forwarding{TCPIdleTimeout: time.Hour}
	r.Profile.Forwards = []service.ForwardRule{{
		Direction: service.ForwardMeshToHost, Protocol: "tcp", Listen: ":443", Target: "127.0.0.1:8443", ProxyProtocol: "v1",
	}}
	require.NoError(t, r.Inspect(t.Context()))
	require.Equal(t, SaveOnly, original.ChangeTo(r))
	store := Store{Dir: t.TempDir()}
	require.NoError(t, store.Save(&r))
	records, err := store.Load(t.Context())
	require.NoError(t, err)
	require.Len(t, records, 1)
	got := records[0]
	require.Equal(t, service.ModeVPN, got.Info.Mode)
	require.Empty(t, got.Deployment().Forwards)
	require.Nil(t, got.Deployment().Overrides.Forwarding)
	require.Zero(t, got.Info.Settings(service.NodeOverrides{}).Forwarding)
	require.Equal(t, time.Hour, got.Settings().Forwarding.TCPIdleTimeout)
	invalid := got
	invalid.Profile.Overrides.Forwarding = &service.Forwarding{UDPIdleTimeout: -time.Second}
	require.ErrorContains(t, invalid.Inspect(t.Context()), "forwarding.udp_idle_timeout")
	got.Profile.Mode = service.ModeForward
	require.NoError(t, got.Inspect(t.Context()))
	require.Equal(t, r.Profile.Forwards, got.Info.Forwards)
	require.Equal(t, time.Hour, got.Info.Settings(service.NodeOverrides{}).Forwarding.TCPIdleTimeout)
	next := got
	next.Profile.Forwards = slices.Clone(got.Profile.Forwards)
	next.Profile.Forwards[0].ProxyProtocol = "v2"
	require.Equal(t, Reconnect, got.ChangeTo(next))
	next = got
	next.Restore(Forwarding)
	require.Equal(t, Reconnect, got.ChangeTo(next))
	require.Equal(t, 30*time.Minute, next.Settings().Forwarding.TCPIdleTimeout)
}

func TestExplicitListenersSurviveDeploymentUpdate(t *testing.T) {
	ctx := t.Context()
	files := deploymentFiles(t)
	files["node.yml"] = []byte("static_peers: [udp://192.0.2.1:4242]")
	base, err := Import(ctx, deploymentYAML(t, files), nil)
	require.NoError(t, err)
	require.Nil(t, base.Settings().Listen)
	require.NoError(t, base.ValidateListeners())

	explicit := base
	explicit.Profile.Overrides.Listen = &service.ListenerConfig{Endpoints: service.Endpoints{UDP: []netip.AddrPort{
		netip.MustParseAddrPort("0.0.0.0:4242"), netip.MustParseAddrPort("[::]:4242"),
	}}}
	require.NoError(t, explicit.Inspect(ctx))
	require.True(t, base.Edited(explicit))
	require.Equal(t, Reconnect, base.ChangeTo(explicit))
	store := Store{Dir: t.TempDir()}
	require.NoError(t, store.Save(&explicit))
	saved, err := store.Load(ctx)
	require.NoError(t, err)
	require.Len(t, saved, 1)
	require.Equal(t, explicit.Settings().Listen, saved[0].Profile.Overrides.Listen)

	updated, err := saved[0].UpdateProfile(ctx, *explicit.Deployment())
	require.NoError(t, err)
	require.NoError(t, updated.Inspect(ctx))
	require.Nil(t, updated.Profile.Overrides.Listen)
	require.Equal(t, explicit.Settings().Listen, updated.Info.Settings(service.NodeOverrides{}).Listen)
	require.Equal(t, SaveOnly, saved[0].ChangeTo(updated))
	require.Equal(t, Reconnect, base.ChangeTo(updated))
}

func TestEditWebSocketListener(t *testing.T) {
	const current = "ws://127.0.0.1:8080/mesh"
	var r Record
	r.Profile.Overrides.Listen = &service.ListenerConfig{
		Endpoints: service.Endpoints{TCP: []netip.AddrPort{netip.MustParseAddrPort("0.0.0.0:8000")}},
		WS:        []string{current},
	}
	conflict := i18n.Problem{Code: "listen.conflict"}
	require.ErrorIs(t, r.ValidateEndpoint(Listen, "", "ws://127.0.0.1:8080/other"), conflict)
	require.ErrorIs(t, r.ValidateEndpoint(Listen, current, "ws://127.0.0.1:8000/mesh"), conflict)
	require.ErrorIs(t, r.ValidateEndpoint(Listen, "tcp://0.0.0.0:8000", "tcp://0.0.0.0:8080"), conflict)
	require.NoError(t, r.ValidateEndpoint(Listen, current, "ws://127.0.0.1:8080/other"))
	require.NoError(t, r.ValidateEndpoint(Listen, "", "ws://127.0.0.2:8080/mesh"))
	require.NoError(t, r.ValidateEndpoint(Listen, "", "udp://0.0.0.0:8080"))
}

func TestLocalOverrideOrder(t *testing.T) {
	files := deploymentFiles(t)
	files["node.yml"] = []byte("static_peers: [tcp://192.0.2.1:443, 'tcp://[2001:db8::1]:443']")
	r, err := Import(t.Context(), deploymentYAML(t, files), nil)
	require.NoError(t, err)
	edit := r
	alias := "tcp://[2001:db8:0::1]:443"
	edit.Profile.Entrypoints = &[]string{r.Base.Entrypoints[0], alias, alias}
	require.NoError(t, edit.Inspect(t.Context()))
	require.Nil(t, edit.Profile.Entrypoints)
	require.Equal(t, SaveOnly, r.ChangeTo(edit))
	edit.Profile.Entrypoints = &[]string{alias, r.Base.Entrypoints[0]}
	require.NoError(t, edit.Inspect(t.Context()))
	require.Equal(t, SaveOnly, r.ChangeTo(edit))
	store := Store{Dir: t.TempDir()}
	require.NoError(t, store.Save(&edit))
	records, err := store.Load(t.Context())
	require.NoError(t, err)
	require.Len(t, records, 1)
	require.Equal(t, edit.Entrypoints(), records[0].Entrypoints())
}

func TestLocalForwardAliases(t *testing.T) {
	files := deploymentFiles(t)
	files["node.yml"] = []byte("interface: {mode: netstack}")
	files["client.yml"] = []byte("name: Office\noverrides:\n  forwards: [{direction: in, protocol: udp, listen: ':53', target: '127.0.0.1:5353'}]")
	r, err := ReadNetwork(t.Context(), "Office", files)
	require.NoError(t, err)
	require.Len(t, r.Info.Forwards, 1)
	require.Equal(t, service.ForwardMeshToHost, r.Info.Forwards[0].Direction)
}

func TestDNSRouteCoverage(t *testing.T) {
	routes := []netip.Prefix{netip.MustParsePrefix("192.168.10.0/24"), netip.MustParsePrefix("::/0")}
	for _, bad := range []DNS{
		{Servers: []string{"1.1.1.1"}},
		{Servers: []string{"::1"}},
		{Servers: []string{"::ffff:192.168.10.20"}},
		{Servers: []string{"192.168.10.20:53"}},
		{Servers: []string{"fe80::1%eth0"}},
		{Search: []string{"corp.example"}},
		{Servers: []string{"192.168.10.53"}, Search: []string{"bad..example"}},
		{Servers: []string{"192.168.10.53"}, Search: []string{"-a.example"}},
		{Servers: []string{"192.168.10.53"}, Search: []string{"corp\nnameserver 1.1.1.1"}},
	} {
		_, err := bad.Validate(routes)
		require.Error(t, err, "%v", bad)
	}
	dns := DNS{Servers: []string{"192.168.10.53", "2606:4700:4700::1111"}, Search: []string{"internal"}}
	valid, err := dns.Validate(routes)
	require.NoError(t, err)
	require.Equal(t, dns, valid)
}

func TestDeploymentMergeAndRestore(t *testing.T) {
	ctx := t.Context()
	files := deploymentFiles(t)
	files["node.yml"] = []byte("static_peers: [tcp://192.0.2.1:443]\nfirewall: {inbound: [{proto: tcp, port: 443, groups: [Ops]}]}\n")
	original, err := Import(ctx, deploymentYAML(t, files), nil)
	require.NoError(t, err)
	local := original
	local.Profile.Firewall = &firewall.Config{Inbound: []firewall.Rule{{Proto: "icmp", Groups: []string{"Ops", "007"}}}}
	require.Equal(t, ApplyFirewall, original.ChangeTo(local))
	local.Profile.Entrypoints = &[]string{}
	local.Profile.PathPolicy = &waysplice.PathPolicy{Default: waysplice.DirectOnly}
	require.Equal(t, Reconnect, original.ChangeTo(local))
	local.DNS = DNS{Servers: []string{"10.13.0.9", "fd13::2", "10.13.0.9"}, Search: []string{"Dev.Example.", "dev.example"}}
	require.NoError(t, local.Inspect(ctx))
	require.Equal(t, []string{"10.13.0.9", "fd13::2"}, local.DNS.Servers)
	require.Equal(t, []string{"dev.example"}, local.DNS.Search)
	cfg := []byte("static_peers: [tcp://192.0.2.2:443]\nfirewall: {}\npaths: {}")
	_, err = local.Update(ctx, bytes.NewReader(cfg))
	require.Error(t, err)
	cfg = []byte("static_peers: [tcp://192.0.2.2:443]\nfirewall: {}\ninterface: {mode: netstack}\n")
	next, err := local.Update(ctx, bytes.NewReader(cfg))
	require.NoError(t, err)
	require.ElementsMatch(t, []Category{Entrypoints, Firewall, Paths}, next.Differences(next.Imported()))
	next.Restore(Entrypoints)
	require.NoError(t, next.Inspect(ctx))
	require.Equal(t, local.ID, next.ID)
	require.Equal(t, local.Profile.Key, next.Profile.Key)
	require.Equal(t, service.ModeForward, next.Profile.Mode)
	require.Equal(t, []string{"tcp://192.0.2.2:443"}, next.Info.Entrypoints)
	require.Equal(t, *local.Profile.Firewall, next.Info.Firewall)
	require.Equal(t, waysplice.DirectOnly, next.Info.PathPolicy.Default)
	store := Store{Dir: t.TempDir()}
	require.NoError(t, store.Save(&next))
	records, err := store.Load(ctx)
	require.NoError(t, err)
	require.Len(t, records, 1)
	stored := records[0]
	require.False(t, next.Edited(stored))
	stored.Restore(Firewall)
	require.Equal(t, ApplyFirewall, next.ChangeTo(stored))
	require.Nil(t, stored.Firewall().Outbound)
	require.Empty(t, stored.Firewall().Inbound)
	stored.Restore(Paths)
	require.Equal(t, waysplice.Auto, stored.Paths().Default)
	_, err = local.Update(ctx, deploymentYAML(t, map[string][]byte{"node.yml": cfg, "pki/node.pem": files["pki/node.pem"]}))
	require.ErrorIs(t, err, i18n.Problem{Code: "error.pair"})
}

func TestClearedOverridesSurviveReopen(t *testing.T) {
	files := deploymentFiles(t)
	upstream := waysplice.PeerID{3}
	files["node.yml"] = []byte("static_peers: [tcp://192.0.2.1:443]\nupstream_peer: " + upstream.String() + "\nkeepalive_peers: [10.13.0.3]\nroutes: {accept: [{prefix: 192.0.2.0/24}]}\nfirewall: {}")
	rec, err := Import(t.Context(), deploymentYAML(t, files), nil)
	require.NoError(t, err)
	rec.Profile.Overrides.KeepalivePeers = new([]netip.Addr)
	require.Equal(t, Reconnect, rec.Imported().ChangeTo(rec))
	rec.Profile.Overrides.UpstreamPeer = new(waysplice.PeerID)
	require.Empty(t, *rec.Deployment().Overrides.KeepalivePeers)
	rec.Profile.Entrypoints = new([]string)
	rec.Profile.Imports = new(waysplice.ImportedRoutes)
	rec.Profile.Firewall = &firewall.Config{Outbound: []firewall.Rule{}}
	store := Store{Dir: t.TempDir()}
	require.NoError(t, store.Save(&rec))
	records, err := store.Load(t.Context())
	require.NoError(t, err)
	require.Len(t, records, 1)
	got := records[0]
	require.Zero(t, got.Settings().UpstreamPeer)
	require.Empty(t, got.Settings().KeepalivePeers)
	require.Empty(t, got.Info.Entrypoints)
	require.Empty(t, got.Info.Imports)
	require.Equal(t, []firewall.Rule{}, got.Info.Firewall.Outbound)
	require.Equal(t, []Category{Entrypoints, Routes, Firewall, Upstream, Keepalive}, got.Differences(got.Imported()))
	updated, err := got.Update(t.Context(), strings.NewReader("firewall: {inbound: [{proto: icmp, peer: any}]}"))
	require.NoError(t, err)
	require.NoError(t, updated.Inspect(t.Context()))
	require.Equal(t, rec.Firewall(), updated.Firewall())
	updated.Restore(Firewall)
	require.Len(t, updated.Firewall().Inbound, 1)
	require.Nil(t, updated.Firewall().Outbound)
	got.Restore(Upstream)
	require.Equal(t, upstream, got.Settings().UpstreamPeer)
	require.Error(t, got.ValidateUpstream())
	got.Restore(Keepalive)
	require.Equal(t, []netip.Addr{netip.MustParseAddr("10.13.0.3")}, got.Settings().KeepalivePeers)
	got.Restore(Routes)
	require.Len(t, got.Imports(), 1)
	require.Empty(t, got.Entrypoints())
}

func TestEffectiveChanges(t *testing.T) {
	r := Record{Profile: service.Profile{Mode: service.ModeVPN}}
	entries := []string{"tcp://192.0.2.1:53", "tcp://192.0.2.2:53"}
	r.Base.Entrypoints = entries
	next := r
	next.Profile.Entrypoints = &[]string{entries[1], entries[0]}
	require.Equal(t, SaveOnly, r.ChangeTo(next))
	next.Profile.PathPolicy = &waysplice.PathPolicy{Default: waysplice.DirectOnly}
	require.Equal(t, ApplyPaths, r.ChangeTo(next))
	next.Profile.Firewall = &firewall.Config{Outbound: []firewall.Rule{}}
	require.Equal(t, Reconnect, r.ChangeTo(next))
	next.Profile.PathPolicy = nil
	require.Equal(t, ApplyFirewall, r.ChangeTo(next))
	next.Profile.Node = []byte("replacement")
	require.Equal(t, Reconnect, r.ChangeTo(next))

	r.Profile.Overrides.Publication = &service.EndpointPolicy{Hide: true}
	next = r
	ep := service.Endpoints{TCP: []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:443")}}
	next.Profile.Overrides.Publication = &service.EndpointPolicy{Hide: true, Endpoints: ep}
	require.True(t, r.Edited(next))
	require.Equal(t, SaveOnly, r.ChangeTo(next))
	next.Profile.Overrides.Publication.Hide = false
	require.Equal(t, Reconnect, r.ChangeTo(next))
	next = r
	next.Profile.Overrides.UpstreamPeer = &waysplice.PeerID{3}
	require.Equal(t, Reconnect, r.ChangeTo(next))
	r = next
	next.Profile.Overrides.Publication = &service.EndpointPolicy{Endpoints: ep}
	require.Equal(t, SaveOnly, r.ChangeTo(next))
}

func TestExportSavedDeployment(t *testing.T) {
	ctx := t.Context()
	files := deploymentFiles(t)
	dir := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(dir, "pki"), 0o700))
	for name, data := range files {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), data, 0o600))
	}
	files["node.yml"] = []byte(`relay: true
interface: {mode: vpn, mtu: 1360}
transport:
  listen: {automatic: true}
  advertise: {udp: ['192.0.2.9:4242']}
  hide_endpoints: true
static_peers: [tcp://192.0.2.2:443]
probe: {interval: 10s}
trust:
  deny_peers: ['aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa']
firewall: {}
routes: {accept: [{prefix: 192.0.2.0/24}]}
`)
	rec, err := Import(ctx, deploymentYAML(t, files), nil)
	require.NoError(t, err)
	rec.DNS = DNS{Servers: []string{"10.13.0.9"}, Search: []string{"dev.example"}}
	rec.Profile.Entrypoints = &[]string{}
	rec.Profile.Imports = &waysplice.ImportedRoutes{}
	rec.Profile.PathPolicy = &waysplice.PathPolicy{Default: waysplice.DirectOnly, Peers: map[netip.Addr]waysplice.PathMode{
		netip.MustParseAddr("fd13::3"):   waysplice.Auto,
		netip.MustParseAddr("fd13::4"):   waysplice.PreferStatic,
		netip.MustParseAddr("10.13.0.5"): waysplice.StaticOnly,
	}}
	rec.Profile.Forwards = []service.ForwardRule{{Direction: "host_to_mesh", Protocol: "tcp", Listen: "127.0.0.1:0", Target: "[fd13::3]:80"}}
	rec.Profile.Firewall = &firewall.Config{
		Inbound:  []firewall.Rule{{Proto: "tcp", Port: "80", Groups: []string{"007", "Dev"}, LocalCIDR: "any"}},
		Outbound: []firewall.Rule{{Proto: "icmp", Peer: "any"}},
		Forward:  []firewall.Rule{{Direction: firewall.ForwardIn, Proto: "udp", Port: "53", Groups: []string{"007"}, LocalCIDR: "192.0.2.0/24"}},
	}
	for _, mode := range []string{service.ModeVPN, service.ModeForward} {
		rec.Profile.Mode = mode
		require.NoError(t, rec.Inspect(ctx))
		p := rec.Deployment()
		data, err := p.ExportYAML()
		require.NoError(t, err)
		full := filepath.Join(dir, "office.yml")
		require.NoError(t, os.WriteFile(full, data, 0o600))
		require.NoError(t, service.Check(ctx, full, service.Options{}))
		restored, err := Import(ctx, bytes.NewReader(data), nil)
		require.NoError(t, err)
		refreshed, err := rec.Update(ctx, bytes.NewReader(data))
		require.NoError(t, err)
		require.Equal(t, rec.DNS, refreshed.DNS)
		require.Equal(t, rec.Profile.Key, refreshed.Profile.Key)
		require.Equal(t, mode, restored.Info.Mode)
		require.Equal(t, rec.Info.Member.ID, restored.Info.Member.ID)
		require.Equal(t, p.Forwards, restored.Info.Forwards)
		require.Equal(t, rec.Paths(), restored.Paths())
		require.Equal(t, rec.Firewall(), restored.Firewall())
		require.Equal(t, rec.Settings(), restored.Settings())
		require.Equal(t, rec.Info.MTU, restored.Info.MTU)
		require.Empty(t, restored.DNS)
		require.Empty(t, restored.Entrypoints())
		require.Empty(t, restored.Imports())
		config, err := p.ExportTemplate(nil)
		require.NoError(t, err)
		require.NotContains(t, string(config), "PRIVATE KEY")
		yamlPath := filepath.Join(dir, "node.yml")
		require.NoError(t, os.WriteFile(yamlPath, config, 0o600))
		require.NoError(t, service.Check(ctx, yamlPath, service.Options{}))
		updated, err := restored.Update(ctx, bytes.NewReader(config))
		require.NoError(t, err)
		require.NoError(t, updated.Inspect(ctx))
		require.Empty(t, restored.Differences(updated))
		require.True(t, updated.Settings().Listen.Automatic)
	}
	rec.Profile.Mode = service.ModeVPN
	rec.Profile.Imports = &waysplice.ImportedRoutes{{Prefix: netip.MustParsePrefix("0.0.0.0/0")}}
	for _, policy := range []firewall.Config{{}, {Outbound: []firewall.Rule{}}} {
		rec.Profile.Firewall = &policy
		data, err := rec.Deployment().ExportYAML()
		require.NoError(t, err)
		full := filepath.Join(dir, "default.yml")
		require.NoError(t, os.WriteFile(full, data, 0o600))
		require.NoError(t, service.Check(ctx, full, service.Options{}))
		restored, err := Import(ctx, bytes.NewReader(data), nil)
		require.NoError(t, err)
		require.Equal(t, rec.Firewall(), restored.Firewall())
		require.Equal(t, rec.Imports(), restored.Imports())
	}
}

func TestDeploymentFollowsConvergedOverrides(t *testing.T) {
	files := deploymentFiles(t)
	r, err := Import(t.Context(), deploymentYAML(t, files), nil)
	require.NoError(t, err)
	r.Profile.Entrypoints = &[]string{"tcp://192.0.2.1:443"}
	r.Profile.Imports = &waysplice.ImportedRoutes{{Prefix: netip.MustParsePrefix("192.0.2.0/24")}}
	r.Profile.PathPolicy = &waysplice.PathPolicy{Default: waysplice.DirectOnly}
	r.Profile.Firewall = &firewall.Config{Outbound: []firewall.Rule{}}
	require.NoError(t, r.Inspect(t.Context()))
	matching := []byte(`static_peers: [tcp://192.0.2.1:443]
routes: {accept: [{prefix: 192.0.2.0/24}]}
path_policy: {default: direct-only}
firewall: {outbound: []}`)
	next, err := r.Update(t.Context(), bytes.NewReader(matching))
	require.NoError(t, err)
	require.False(t, next.Edited(next.Imported()), "matching deployment values should follow the imported source")
	require.NoError(t, next.Inspect(t.Context()))
	last, err := next.Update(t.Context(), deploymentYAML(t, files))
	require.NoError(t, err)
	require.Empty(t, last.Differences(last.Imported()))
}

func TestEncryptedNetwork(t *testing.T) {
	ctx := t.Context()
	files := deploymentFiles(t)
	files["node.yml"] = []byte("interface: {mode: netstack}\nforwards: [{direction: in, protocol: udp, listen: ':53', target: '127.0.0.1:5353'}]")
	key, err := pki.ParseKeyPEM(files["pki/node.key"], "")
	require.NoError(t, err)
	encrypted, err := pki.EncodeKeyPEM(key, "secret")
	require.NoError(t, err)
	config := files["node.yml"]
	files["node.yml"] = []byte("trust: {deny_peers: ['" + strings.Repeat("0", 64) + "']}")
	for _, keyPEM := range [][]byte{files["pki/node.key"], encrypted} {
		files["pki/node.key"] = keyPEM
		_, err = Import(ctx, deploymentYAML(t, files), nil)
		require.ErrorContains(t, err, "trust.deny_peers")
	}
	files["node.yml"] = config
	rec, err := Import(ctx, deploymentYAML(t, files), nil)
	require.NoError(t, err)
	require.True(t, rec.Locked())
	original := rec.Info
	unrelated := deploymentFiles(t)
	bad := rec.Profile
	bad.Root = unrelated["pki/root.pem"]
	_, err = ImportProfile(ctx, bad, nil)
	require.Error(t, err)
	store := Store{Dir: t.TempDir()}
	require.NoError(t, store.Save(&rec))
	dir := filepath.Join(store.Dir, "networks", rec.ID)
	onDisk, err := workspace.Read(dir)
	require.NoError(t, err)
	var cfg struct{ Name string }
	require.NoError(t, workspace.Decode(onDisk["client.yml"], &cfg))
	require.Equal(t, rec.Name, cfg.Name)
	require.Equal(t, encrypted, onDisk["pki/node.key"])
	require.NotContains(t, string(onDisk["node.yml"]), "PRIVATE KEY")
	keyPath := filepath.Join(dir, "pki", "node.key")
	old, err := os.Stat(keyPath)
	require.NoError(t, err)
	rec.Profile.Forwards = nil
	rec.Name = "Renamed"
	rec.DNS = DNS{Servers: []string{"10.13.0.3"}}
	rec.Profile.PathPolicy = &waysplice.PathPolicy{Peers: map[netip.Addr]waysplice.PathMode{
		netip.MustParseAddr("10.13.0.1"): waysplice.RelayOnly,
		netip.MustParseAddr("fd13::4"):   waysplice.PreferStatic,
	}}
	require.NoError(t, rec.Inspect(ctx))
	require.NoError(t, store.Save(&rec))
	after, err := os.Stat(keyPath)
	require.NoError(t, err)
	require.True(t, os.SameFile(old, after))
	records, err := store.Load(ctx)
	require.NoError(t, err)
	require.Len(t, records, 1)
	stored := records[0]
	require.Equal(t, "demo", stored.ID)
	require.Equal(t, "Renamed", stored.Name)
	require.Equal(t, original.Member, stored.Info.Member)
	require.Equal(t, rec.DNS, stored.DNS)
	require.Empty(t, stored.Info.Forwards)
	require.Len(t, stored.Base.Forwards, 1)
	require.Equal(t, rec.Profile.PathPolicy, stored.Profile.PathPolicy)
	_, err = stored.Unlock(ctx, "incorrect")
	require.Error(t, err)
	plain, err := stored.Unlock(ctx, "secret")
	require.NoError(t, err)
	running := stored.Deployment()
	running.Key = plain
	info, err := service.InspectProfile(ctx, running)
	require.NoError(t, err)
	require.Equal(t, stored.Info.Cluster, info.Cluster)
	require.Equal(t, stored.Info.Root, info.Root)
	require.Equal(t, stored.Info.Member, info.Member)
	clear(plain)
	exported, err := stored.Deployment().ExportYAML()
	require.NoError(t, err)
	p, err := service.ReadProfile(bytes.NewReader(exported))
	require.NoError(t, err)
	require.Equal(t, encrypted, p.Key)
	other, err := NewRequest("other", "ed25519", "secret")
	require.NoError(t, err)
	p.Key = nil
	_, err = ImportProfile(ctx, *p, &other)
	require.ErrorIs(t, err, i18n.Problem{Code: "error.keyMismatch"})
	stored.Profile.Key = other.Profile.Key
	_, err = stored.Unlock(ctx, "secret")
	require.ErrorContains(t, err, "match")
}

func TestDirectoryNamesAndExternalEdits(t *testing.T) {
	store := Store{Dir: t.TempDir()}
	for _, name := range []string{"CON:office", "con/office", "NUL"} {
		rec, err := NewRequest(name, "ed25519", "secret")
		require.NoError(t, err)
		require.NoError(t, store.Save(&rec))
	}
	records, err := store.Load(t.Context())
	require.NoError(t, err)
	require.Len(t, records, 3)
	require.Equal(t, "CON-office", records[0].ID)
	require.Equal(t, "_NUL", records[1].ID)
	require.Equal(t, "con-office-2", records[2].ID)
	records, err = store.SetGroup(records, "Office")
	require.NoError(t, err)
	pending, err := store.LoadRequests(t.Context())
	require.NoError(t, err)
	require.Equal(t, records, pending)
	stale := records[0]
	require.True(t, stale.Locked())
	file := filepath.Join(store.Dir, "networks", stale.ID, "client.yml")
	require.NoError(t, os.WriteFile(file, []byte("name: External\n"), 0o600))
	stale.Name = "Local"
	require.ErrorIs(t, store.Save(&stale), i18n.Problem{Code: "workspace.changed"})
	require.ErrorIs(t, store.Delete(stale), i18n.Problem{Code: "workspace.changed"})
	records, err = store.Load(t.Context())
	require.NoError(t, err)
	require.Equal(t, "External", records[0].Name)
	_, err = store.SetGroup([]Record{pending[1], pending[0]}, "Home")
	require.ErrorIs(t, err, i18n.Problem{Code: "workspace.changed"})
	records, err = store.Load(t.Context())
	require.NoError(t, err)
	require.Equal(t, "Office", records[1].Group)
	moved, err := store.SetGroup(records[1:], "Home")
	require.NoError(t, err)
	require.Equal(t, "Home", moved[1].Group)
	_, err = store.SetGroup(moved, "")
	require.NoError(t, err)
	records, err = store.Load(t.Context())
	require.NoError(t, err)
	for i, r := range records {
		require.Empty(t, r.Group)
		require.Equal(t, pending[i].ID, r.ID)
		require.Equal(t, pending[i].CSR, r.CSR)
	}
}

func TestLocalOverrideValidation(t *testing.T) {
	ctx := t.Context()
	files := deploymentFiles(t)
	files["node.yml"] = []byte("{}")
	for _, override := range []string{
		"listen: {automatic: true, udp: ['127.0.0.1:4242']}",
		"delivery: {groups: ['ff0f::1']}",
		"path_policy: null",
		"path_policy: {default: null}",
		"path_policy: {peers: {'fd13::3': direct-only, 'fd13:0::3': relay-only}}",
		"firewall: null",
		"firewall: {inbound: [{proto: any, peer: any, groups: [null]}]}",
		"firewall: {inbound: [{proto: any, peer: any, cidr: ''}]}",
		"firewall: {inbound: [{proto: any, groups: ['bad group']}]}",
	} {
		files["client.yml"] = []byte("name: Lab\noverrides:\n  " + override + "\n")
		_, err := ReadNetwork(ctx, "lab", files)
		require.Error(t, err, override)
	}

	files["client.yml"] = []byte("name: ' Lab '\noverrides:\n  firewall: {inbound: [{proto: tcp, port: 53, groups: [007, Ops]}]}")
	r, err := ReadNetwork(ctx, "lab", files)
	require.NoError(t, err)
	require.Equal(t, "Lab", r.Name)
	require.Equal(t, []string{"007", "Ops"}, r.Info.Firewall.Inbound[0].Groups)
	cfg, err := r.Deployment().ExportTemplate(nil)
	require.NoError(t, err)
	files["node.yml"] = cfg
	files["client.yml"] = []byte("name: Lab")
	inherited, err := ReadNetwork(ctx, "lab", files)
	require.NoError(t, err)
	require.True(t, r.Firewall().Equal(inherited.Firewall()))
	files["node.yml"] = append(cfg, []byte("path_policy: {default: direct-only}\n")...)
	files["client.yml"] = []byte("name: Lab\noverrides: {firewall: {}, path_policy: {}}")
	empty, err := ReadNetwork(ctx, "lab", files)
	require.NoError(t, err)
	store := Store{Dir: t.TempDir()}
	snapshot := workspace.Files{}
	snapshot.Add("networks/lab", files)
	require.NoError(t, workspace.Restore(store.Dir, snapshot))
	require.NoError(t, store.Save(&empty))
	loaded, err := store.Load(ctx)
	require.NoError(t, err)
	require.Len(t, loaded, 1)
	require.Equal(t, firewall.Config{}, loaded[0].Firewall())
	require.Equal(t, waysplice.Auto, loaded[0].Paths().Default)
	files["client.yml"] = []byte("name: '  '")
	_, err = ReadNetwork(ctx, "lab", files)
	require.ErrorIs(t, err, i18n.Problem{Code: "error.identity"})
}

func TestNodeOverridesRoundTrip(t *testing.T) {
	ctx := t.Context()
	host := demo.NewHost(2)
	host.CertificateRoutes = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
	host.AnycastIPs = []netip.Addr{netip.MustParseAddr("10.13.0.200")}
	opts, err := demo.NodeOptions(host)
	require.NoError(t, err)
	files, err := demo.CredentialFiles(opts[0].Auth)
	require.NoError(t, err)
	imported, local := waysplice.PeerID{1}, waysplice.PeerID{2}
	inheritedCert, localCert := string(files["pki/root.pem"]), string(files["pki/node.pem"])
	files["node.yml"], err = yaml.Marshal(map[string]any{"relay": true, "trust": service.DenyList{
		DenyPeers: []waysplice.PeerID{imported}, DenyCertificates: []string{inheritedCert},
	}})
	require.NoError(t, err)
	rec, err := Import(ctx, deploymentYAML(t, files), nil)
	require.NoError(t, err)
	listen := service.Endpoints{UDP: []netip.AddrPort{netip.MustParseAddrPort("0.0.0.0:0")}, TCP: []netip.AddrPort{netip.MustParseAddrPort("[::]:4242")}}
	published := service.Endpoints{UDP: []netip.AddrPort{netip.MustParseAddrPort("198.51.100.5:4242")}, TCP: []netip.AddrPort{netip.MustParseAddrPort("[2001:db8::1]:443")}}
	rec.Profile.Entrypoints = &[]string{"wss://mesh.example/mesh", "tcp://192.0.2.1:443"}
	rec.Profile.Overrides = service.NodeOverrides{
		UpstreamPeer:   &waysplice.PeerID{3},
		KeepalivePeers: &[]netip.Addr{netip.MustParseAddr("10.13.0.3")},
		Listen:         &service.ListenerConfig{Endpoints: listen}, Publication: &service.EndpointPolicy{Hide: true, Endpoints: published},
		Relay: new(false), MTU: new(uint32(1350)),
		DenyList:      service.DenyList{DenyPeers: []waysplice.PeerID{local}, DenyCertificates: []string{inheritedCert, localCert}},
		Announcements: &service.RouteAnnouncements{Prefixes: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/25")}, AnycastIPs: host.AnycastIPs},
		Delivery:      &service.GroupDelivery{Broadcast: true, Multicast: true, Groups: []netip.Addr{netip.MustParseAddr("239.1.1.1"), netip.MustParseAddr("ff05::1")}},
		Timing:        &service.Timing{DialTimeout: time.Second * 5, Interval: 1500 * time.Millisecond, FailureThreshold: 5},
		Forwarding:    &service.Forwarding{TCPIdleTimeout: time.Hour, UDPIdleTimeout: 45 * time.Second},
		Limits:        &service.Capacity{MaxSessions: 128, MaxCircuits: 64, CircuitsPerNeighbor: 8, BytesPerSecond: 4 << 20},
		TLS:           &service.TLSOptions{ALPN: []string{"lab/1"}, CurvePreferences: []string{"X25519MLKEM768", "X25519"}},
	}
	require.NoError(t, rec.Inspect(ctx))
	require.Equal(t, Reconnect, rec.Imported().ChangeTo(rec))
	require.Equal(t, []waysplice.PeerID{imported, local}, rec.Settings().DenyPeers)
	require.Equal(t, []string{inheritedCert, localCert}, rec.Settings().DenyCertificates)
	require.ElementsMatch(t, append([]Category{Entrypoints}, nodeCategories...), rec.Differences(rec.Imported()))
	store := Store{Dir: t.TempDir()}
	require.NoError(t, store.Save(&rec))
	records, err := store.Load(ctx)
	require.NoError(t, err)
	require.Len(t, records, 1)
	stored := records[0]
	require.Equal(t, rec.Profile.Overrides, stored.Profile.Overrides)
	require.Equal(t, rec.Profile.Config, stored.Profile.Config)
	data, err := stored.Deployment().ExportYAML()
	require.NoError(t, err)
	exported, err := Import(ctx, bytes.NewReader(data), nil)
	require.NoError(t, err)
	require.Equal(t, rec.Settings(), exported.Settings())
	require.Equal(t, rec.Entrypoints(), exported.Info.Entrypoints)
	require.Equal(t, SaveOnly, rec.ChangeTo(exported))
	require.False(t, exported.Profile.Overrides.Active())
	// An incoming block must not erase a local block on the same key.
	config := []byte("interface: {mtu: 1400}\ntrust: {deny_peers: ['" + local.String() + "']}\n")
	updated, err := stored.UpdateProfile(ctx, service.Profile{Config: config})
	require.NoError(t, err)
	require.Equal(t, uint32(1350), updated.Settings().MTU)
	require.Equal(t, []waysplice.PeerID{local}, updated.Settings().DenyPeers)
	updated.Restore(MTU)
	require.Equal(t, uint32(1400), updated.Settings().MTU)
	updated, err = updated.UpdateProfile(ctx, service.Profile{Config: []byte("{}")})
	require.NoError(t, err)
	require.Equal(t, []waysplice.PeerID{local}, updated.Settings().DenyPeers)
	require.Equal(t, []string{inheritedCert, localCert}, updated.Settings().DenyCertificates)
}

func TestDormantSubscriptionsAndClearedSettings(t *testing.T) {
	files := deploymentFiles(t)
	files["node.yml"] = []byte("relay: true\ntransport: {listen: {udp: ['0.0.0.0:4242']}, alpn: ['test/1']}\ninterface: {mtu: 1400}\nprobe: {interval: 5s}")
	rec, err := Import(t.Context(), deploymentYAML(t, files), nil)
	require.NoError(t, err)
	rec.Profile.Overrides = service.NodeOverrides{Listen: &service.ListenerConfig{}, Relay: new(false), MTU: new(uint32(0)), Timing: &service.Timing{}, TLS: &service.TLSOptions{}}
	require.NoError(t, rec.Inspect(t.Context()))
	next := rec
	next.Profile.Overrides.Delivery = &service.GroupDelivery{Groups: []netip.Addr{netip.MustParseAddr("239.1.1.1")}}
	require.NoError(t, next.Inspect(t.Context()))
	require.True(t, rec.Edited(next))
	require.Equal(t, SaveOnly, rec.ChangeTo(next))
	require.Empty(t, next.Deployment().Overrides.Delivery.Groups)
	store := Store{Dir: t.TempDir()}
	next.Profile.Overrides.Limits = &service.Capacity{}
	require.NoError(t, store.Save(&next))
	config := []byte(string(files["node.yml"]) + "\nmax_sessions: 500\n")
	require.NoError(t, os.WriteFile(filepath.Join(store.Dir, "networks", next.ID, "node.yml"), config, 0o600))
	records, err := store.Load(t.Context())
	require.NoError(t, err)
	require.Len(t, records, 1)
	restored := records[0]
	require.Equal(t, 500, restored.Settings().Limits.MaxSessions, "unchanged limits follow the deployment")
	require.Nil(t, next.Profile.Overrides.Limits)
	require.Equal(t, next.Profile.Overrides, restored.Profile.Overrides)
	active := restored
	active.Profile.Overrides.Delivery = new(restored.Settings().Delivery)
	active.Profile.Overrides.Delivery.Multicast = true
	require.Equal(t, Reconnect, restored.ChangeTo(active))
	require.NoError(t, active.Inspect(t.Context()))
	require.Equal(t, restored.Settings().Delivery.Groups, active.Info.Settings(service.NodeOverrides{}).Delivery.Groups)
	restored.Restore(Listen)
	require.True(t, restored.Settings().Listen.UDP[0].Addr().IsUnspecified())
}
