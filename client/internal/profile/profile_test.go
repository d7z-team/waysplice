package profile

import (
	"archive/zip"
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.d7z.net/waysplice/client/internal/i18n"
	"gopkg.d7z.net/waysplice/examples/demo"
	"gopkg.d7z.net/waysplice/service"

	"github.com/stretchr/testify/require"
)

func archive(t *testing.T, files map[string][]byte) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	writer := zip.NewWriter(&buf)
	for name, data := range files {
		w, err := writer.Create(name)
		require.NoError(t, err)
		_, err = w.Write(data)
		require.NoError(t, err)
	}
	require.NoError(t, writer.Close())
	return &buf
}

func TestEnrollmentAndReplacement(t *testing.T) {
	pending, err := NewRequest("开发网络", "ed25519")
	require.NoError(t, err)
	store := Store{Dir: t.TempDir()}
	require.NoError(t, store.Save(pending))
	entries, err := store.Load(t.Context())
	require.NoError(t, err)
	require.Len(t, entries, 1)
	request, _ := pem.Decode(entries[0].CSR)
	csr, err := x509.ParseCertificateRequest(request.Bytes)
	require.NoError(t, err)
	require.NoError(t, csr.CheckSignature())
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
	files["node.yml"] = []byte("{}")
	rec, err := Import(t.Context(), archive(t, files), &entries[0])
	require.NoError(t, err)
	require.Empty(t, rec.CSR)
	require.Equal(t, pending.ID, rec.ID)
	require.Equal(t, pending.Profile.Key, rec.Profile.Key)
	require.Equal(t, []string{"Dev"}, rec.Info.Member.Groups)
	rec.DNS = ParseDNS("10.13.0.200", "corp.example")
	rec.Profile.Mode = service.ModeForward
	rec.Profile.Forwards = []service.ForwardRule{{Direction: "mesh_to_host", Protocol: "udp", Listen: ":53", Target: "127.0.0.1:5353"}}
	replacement := sign("Ops")
	replacement["pki/root.pem"] = bytes.ReplaceAll(rec.Profile.Root, []byte("\n"), []byte("\r\n"))
	next, err := Import(t.Context(), archive(t, replacement), &rec)
	require.NoError(t, err)
	require.Equal(t, []string{"Ops"}, next.Info.Member.Groups)
	require.Equal(t, rec.DNS, next.DNS)
	require.Equal(t, rec.Profile.Forwards, next.Info.Forwards)
	require.Equal(t, service.ModeForward, next.Info.Mode)
	require.Equal(t, rec.Profile.Root, next.Profile.Root)
	require.NoError(t, store.Save(next))
	loaded, err := store.Load(t.Context())
	require.NoError(t, err)
	require.Equal(t, []string{"Ops"}, loaded[0].Info.Member.Groups)
	files["node.yml"] = []byte("relay: true")
	_, err = Import(t.Context(), archive(t, files), &next)
	require.ErrorIs(t, err, i18n.Problem{Code: "error.configChanged"})
	require.NoError(t, store.Delete(next.ID))
	loaded, err = store.Load(t.Context())
	require.NoError(t, err)
	require.Empty(t, loaded)
}

func TestArchiveBoundariesAndStoreRecovery(t *testing.T) {
	opts, err := demo.NodeOptions(demo.NewHost(1))
	require.NoError(t, err)
	files, err := demo.CredentialFiles(opts[0].Auth)
	require.NoError(t, err)
	files["node.yml"] = []byte("{}")
	rec, err := Import(t.Context(), archive(t, files), nil)
	require.NoError(t, err)
	require.Equal(t, "demo", rec.Name)
	store := Store{Dir: t.TempDir()}
	rec.Name = strings.Repeat("a", 128)
	require.NoError(t, store.Save(rec))
	broken, err := NewRequest("broken", "p256")
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(store.Dir, broken.ID+".vpn"), []byte("!"), 0o600))
	records, err := store.Load(t.Context())
	require.Error(t, err)
	require.Len(t, records, 1)
	require.Equal(t, rec.ID, records[0].ID)
	require.Equal(t, rec.Name, records[0].Name)
	files["../node.key"] = []byte("unexpected")
	_, err = Import(t.Context(), archive(t, files), nil)
	require.ErrorContains(t, err, "../node.key")
	delete(files, "../node.key")
	files["node.yml"] = make([]byte, archiveLimit+1)
	_, err = Import(t.Context(), archive(t, files), nil)
	require.ErrorContains(t, err, "node.yml")
	wrong := rec
	wrong.Profile.Key = broken.Profile.Key
	broken.Profile.Key = rec.Profile.Key
	require.NoError(t, store.Save(broken))
	records, err = store.Load(t.Context())
	require.ErrorIs(t, err, i18n.Problem{Code: "error.keyMismatch"})
	require.Len(t, records, 1)
	require.Equal(t, rec.ID, records[0].ID)
	_, err = Import(t.Context(), archive(t, map[string][]byte{"pki/node.pem": rec.Profile.Node, "pki/grant.pem": rec.Profile.Grant}), &wrong)
	require.ErrorContains(t, err, "match")
}

func TestLocalNetworkSettings(t *testing.T) {
	opts, err := demo.NodeOptions(demo.NewHost(2))
	require.NoError(t, err)
	files, err := demo.CredentialFiles(opts[0].Auth)
	require.NoError(t, err)
	files["node.yml"] = []byte("forwards: [{direction: host_to_mesh, protocol: tcp, listen: '127.0.0.1:0', target: '[fd13::3]:80'}]")
	rec, err := Import(t.Context(), archive(t, files), nil)
	require.NoError(t, err)
	require.Equal(t, service.ModeForward, rec.Profile.Mode)
	require.Len(t, rec.Profile.Forwards, 1)
	rec.Profile.Forwards[0].Listen = "127.0.0.1:9000"
	rec.Profile.Mode = service.ModeVPN
	rec.DNS = ParseDNS("10.13.0.200, fd13:0::3 fd13::3", "Corp.Example., corp.example")
	require.NoError(t, rec.Inspect(t.Context()))
	require.Equal(t, []string{"10.13.0.200", "fd13::3"}, rec.DNS.Servers)
	require.Equal(t, []string{"corp.example"}, rec.DNS.Search)
	require.Empty(t, rec.Deployment().Forwards)
	require.Equal(t, files["node.yml"], rec.Profile.Config)
	store := Store{Dir: t.TempDir()}
	require.NoError(t, store.Save(rec))
	loaded, err := store.Load(t.Context())
	require.NoError(t, err)
	require.Len(t, loaded, 1)
	r := loaded[0]
	require.Equal(t, rec.DNS, r.DNS)
	edited := r
	edited.Profile.Forwards = nil
	require.False(t, r.RequiresReconnect(edited))
	edited.DNS = ParseDNS("10.13.0.201", "corp.example")
	require.True(t, r.RequiresReconnect(edited))
	r.Profile.Mode = service.ModeForward
	require.True(t, rec.RequiresReconnect(r))
	edited.Profile.Mode = service.ModeForward
	require.True(t, r.RequiresReconnect(edited))
	edited.Profile.Forwards = r.Profile.Forwards
	require.False(t, r.RequiresReconnect(edited))
	require.NoError(t, r.Inspect(t.Context()))
	require.Equal(t, "127.0.0.1:9000", r.Info.Forwards[0].Listen)
	r.Profile.Forwards = nil
	require.NoError(t, r.Inspect(t.Context()))
	require.Empty(t, r.Info.Forwards)
}

func TestDNSRouteCoverage(t *testing.T) {
	routes := []netip.Prefix{netip.MustParsePrefix("192.168.10.0/24"), netip.MustParsePrefix("::/0")}
	for _, bad := range []DNS{
		ParseDNS("1.1.1.1", ""), ParseDNS("::1", ""), ParseDNS("::ffff:192.168.10.20", ""),
		ParseDNS("192.168.10.20:53", ""), ParseDNS("fe80::1%eth0", ""), ParseDNS("", "corp.example"),
		ParseDNS("192.168.10.53", "bad..example"), ParseDNS("192.168.10.53", "-a.example"),
		{Servers: []string{"192.168.10.53"}, Search: []string{"corp\nnameserver 1.1.1.1"}},
	} {
		_, err := bad.Validate(routes)
		require.Error(t, err, "%v", bad)
	}
	dns := ParseDNS("192.168.10.53,2606:4700:4700::1111", "internal")
	valid, err := dns.Validate(routes)
	require.NoError(t, err)
	require.Equal(t, dns, valid)
}
