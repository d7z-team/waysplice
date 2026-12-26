package issuer

import (
	"bytes"
	"crypto/sha256"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gopkg.d7z.net/waysplice/client/internal/i18n"
	"gopkg.d7z.net/waysplice/client/internal/profile"
	"gopkg.d7z.net/waysplice/client/internal/workspace"
	"gopkg.d7z.net/waysplice/pki"
	"gopkg.d7z.net/waysplice/service"

	"github.com/stretchr/testify/require"
)

func testAuthorities(t testing.TB, algorithm string, siteDepth int) (*Vault, Authority, Authority) {
	t.Helper()
	v := &Vault{CAs: make(map[string]Authority)}
	now := time.Now().UTC().Truncate(time.Second)
	root := CARequest{Name: "Root", Password: "secret", Algorithm: algorithm, Profile: pki.CAProfile{
		NotBefore: now, NotAfter: now.AddDate(10, 0, 0), MaxPathLen: siteDepth + 1,
	}}
	cluster, err := v.CreateRoot(root, &CARequest{
		Name: "Office", Password: "secret", Algorithm: algorithm,
		Profile: pki.CAProfile{
			NotBefore: now, NotAfter: now.AddDate(5, 0, 0), MaxPathLen: siteDepth,
			Scope:        &pki.Scope{Network: "office", Cluster: true, AnycastPools: []netip.Prefix{netip.MustParsePrefix("10.13.0.0/28")}},
			PermittedIPs: []netip.Prefix{netip.MustParsePrefix("10.13.0.0/24"), netip.MustParsePrefix("fd13::/64")},
		},
	})
	require.NoError(t, err)
	require.Len(t, v.CAs, 2)
	return v, cluster, v.CAs[cluster.RootID()]
}

func identityCA(t testing.TB, v *Vault, root Authority, algorithm string) Authority {
	t.Helper()
	signer, err := root.Unlock("secret")
	require.NoError(t, err)
	now := time.Now()
	identity, err := v.CreateChild(signer, CARequest{
		Name: "Identity", Password: "secret", Algorithm: algorithm,
		Profile: pki.CAProfile{NotBefore: now, NotAfter: now.AddDate(4, 0, 0)},
	})
	require.NoError(t, err)
	return identity
}

func request(t testing.TB, v *Vault, grant, node Authority, algorithm string) (Request, profile.Record) {
	t.Helper()
	rec, err := profile.NewRequest("Alice", algorithm, "")
	require.NoError(t, err)
	csr, err := pki.ParseCSR(rec.CSR)
	require.NoError(t, err)
	return Request{Record: Record{
		Name: rec.Name, CSR: rec.CSR, ClusterID: grant.ClusterID, IdentityID: node.ID(), GrantID: grant.ID(), Config: v.CAs[grant.ClusterID].Config,
		Member: pki.Identity{Addresses: v.Suggest(grant), Scope: pki.Scope{Groups: []string{"Ops"}}}, Expires: time.Now().AddDate(1, 0, 0).Truncate(time.Second),
	}, Approved: sha256.Sum256(csr.RawSubjectPublicKeyInfo)}, rec
}

func TestRootAndClusterCommit(t *testing.T) {
	store := Store{Dir: t.TempDir()}
	now := time.Now().UTC().Truncate(time.Second)
	root := CARequest{Name: "HQ", Algorithm: "ed25519", Password: "secret", Profile: pki.CAProfile{
		NotBefore: now, NotAfter: now.AddDate(2, 0, 0), MaxPathLen: 1,
	}}
	cluster := root
	cluster.Name = "Office"
	cluster.Profile.Scope = &pki.Scope{Network: "office", Cluster: true}
	v4, v6 := SuggestPrefixes()
	cluster.Profile.PermittedIPs = []netip.Prefix{v4, v6}
	create := func(v *Vault) error {
		_, err := v.CreateRoot(root, &cluster)
		return err
	}
	_, err := store.Update(create)
	require.ErrorContains(t, err, "path length")
	v, err := store.Load()
	require.NoError(t, err)
	require.Empty(t, v.CAs)

	cluster.Profile.MaxPathLen = 0
	cluster.Profile.NotAfter = now.AddDate(3, 0, 0)
	_, err = store.Update(create)
	require.NoError(t, err)
	v, err = store.Load()
	require.NoError(t, err)
	require.Len(t, v.CAs, 2)
	for _, ca := range v.CAs {
		require.True(t, ca.CanSign(now))
		require.False(t, ca.CanSign(root.Profile.NotAfter))
		if ca.Role == Cluster {
			require.Equal(t, "HQ", v.CAs[ca.ParentID()].Name)
			require.Equal(t, root.Profile.NotAfter, ca.Chain[0].NotAfter)
			require.Zero(t, ca.RemainingDepth())
		}
	}
}

func TestEnrollAndReplace(t *testing.T) {
	v, cluster, root := testAuthorities(t, "ml-dsa-87", 2)
	node := identityCA(t, v, root, "ml-dsa-87")
	site := cluster
	for i, name := range []string{"Region", "Branch"} {
		signer, err := site.Unlock("secret")
		require.NoError(t, err)
		site, err = v.CreateChild(signer, CARequest{
			Name: name, Password: "secret", Algorithm: "ml-dsa-87",
			Profile: pki.CAProfile{
				NotBefore: time.Now(), NotAfter: time.Now().AddDate(2, 0, 0), MaxPathLen: 1 - i,
				Scope:        &pki.Scope{Network: "office", Groups: []string{"Ops", "IT"}},
				PermittedIPs: []netip.Prefix{netip.PrefixFrom(netip.MustParseAddr("10.13.0.0"), 25+i), netip.PrefixFrom(netip.MustParseAddr("fd13::"), 111+i)},
			},
		})
		require.NoError(t, err)
	}
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	addr := socket.LocalAddr()
	require.NoError(t, socket.Close())
	var first Record
	var alice profile.Record
	for i, config := range []string{
		fmt.Sprintf("transport: {listen: {udp: ['%s']}}", addr),
		fmt.Sprintf("static_peers: ['udp://%s']\ntransport: {listen: {udp: ['127.0.0.1:0']}}", addr),
	} {
		req, local := request(t, v, site, node, "ml-dsa-44")
		req.Config = []byte("interface: {mode: netstack}\n" + config + "\n")
		signed, err := v.Issue(req, "secret", "secret")
		require.NoError(t, err)
		data, err := signed.Inspection(v).Profile().ExportSigned()
		require.NoError(t, err)
		delivery, err := service.ReadProfile(bytes.NewReader(data))
		require.NoError(t, err)
		require.Empty(t, delivery.Key)
		grants, err := pki.ParseCertificatesPEM(delivery.Grant)
		require.NoError(t, err)
		require.Len(t, grants, 4)
		rec, err := profile.Import(t.Context(), bytes.NewReader(data), &local)
		require.NoError(t, err)
		require.Equal(t, local.Profile.Key, rec.Profile.Key)
		require.Equal(t, signed.Member, rec.Info.Member)
		if i == 0 {
			first, alice = signed, rec
		}
		svc, err := service.Start(t.Context(), "", service.Options{Profile: rec.Deployment})
		require.NoError(t, err)
		defer func() { require.NoError(t, svc.Close()) }()
		if i == 1 {
			require.Eventually(t, func() bool {
				status, e := svc.Status(t.Context(), netip.Addr{})
				return e == nil && status.DirectNeighbors == 1
			}, 12*time.Second, 30*time.Millisecond)
		}
	}
	req := Request{Record: first, Approved: first.Member.ID}
	_, err = v.Issue(req, "secret", "secret")
	require.Error(t, err)
	req.Previous = first.ID()
	req.Member.Groups = []string{"IT"}
	replaced, err := v.Issue(req, "secret", "secret")
	require.NoError(t, err)
	deployment := replaced.Inspection(v).Profile()
	data, err := (service.Profile{Node: deployment.Node, Grant: deployment.Grant}).ExportSigned()
	require.NoError(t, err)
	updated, err := profile.Import(t.Context(), bytes.NewReader(data), &alice)
	require.NoError(t, err)
	require.Equal(t, alice.Profile.Config, updated.Profile.Config)
	require.Equal(t, alice.Profile.Key, updated.Profile.Key)
	require.Equal(t, []string{"IT"}, updated.Info.Member.Groups)
	require.Equal(t, alice.Info.Member.Addresses, updated.Info.Member.Addresses)
	backup, err := v.Backup()
	require.NoError(t, err)
	archive, err := ReadBackup(backup)
	require.NoError(t, err)
	restored := &Vault{CAs: map[string]Authority{}}
	require.Error(t, restored.Restore(archive, map[string]string{"": "incorrect"}))
	require.NoError(t, restored.Restore(archive, map[string]string{"": "secret"}))
	var match Record
	for _, r := range restored.History {
		if r.ID() == first.ID() {
			match = r
		}
	}
	require.NotNil(t, match.Grant)
	data, err = match.Inspection(restored).Profile().ExportSigned()
	require.NoError(t, err)
	pkg, err := service.ReadProfile(bytes.NewReader(data))
	require.NoError(t, err)
	require.Equal(t, pki.EncodeCertificatesPEM(first.Inspection(v).Grant), pkg.Grant)
	require.Equal(t, v.Suggest(site), restored.Suggest(site))
}

func TestDelegation(t *testing.T) {
	v, cluster, root := testAuthorities(t, "ed25519", 1)
	node := identityCA(t, v, root, "ed25519")
	root.Key = nil
	v.CAs[root.ID()] = root
	require.False(t, root.CanSign(time.Now()))
	require.True(t, node.CanSign(time.Now()))
	require.Zero(t, node.RemainingDepth())
	require.Equal(t, 1, cluster.RemainingDepth())
	signer, err := cluster.Unlock("secret")
	require.NoError(t, err)
	_, external := request(t, v, cluster, node, "ed25519")
	csr, err := pki.ParseCSR(external.CSR)
	require.NoError(t, err)
	beforeSite, err := v.ReviewRemoval(cluster.ID())
	require.NoError(t, err)
	site, err := v.CreateChild(signer, CARequest{Name: "Branch", CSR: csr.Raw, Approved: sha256.Sum256(csr.RawSubjectPublicKeyInfo), Profile: pki.CAProfile{
		NotBefore: time.Now(), NotAfter: time.Now().AddDate(2, 0, 0),
		Scope:        &pki.Scope{Network: "office", Groups: []string{"Ops"}},
		PermittedIPs: []netip.Prefix{netip.MustParsePrefix("10.13.0.0/26"), netip.MustParsePrefix("fd13::/112")},
	}})
	require.NoError(t, err)
	require.Empty(t, site.Key)
	require.ErrorIs(t, beforeSite.Apply(v), i18n.Problem{Code: "workspace.changed"})
	isolated := &Vault{CAs: map[string]Authority{}}
	invalid := site
	invalid.CRL = []string{"invalid"}
	require.Error(t, isolated.Import(invalid))
	require.Empty(t, isolated.CAs)
	sibling, err := isolated.CreateChild(signer, CARequest{Name: "Other", CSR: csr.Raw, Approved: sha256.Sum256(csr.RawSubjectPublicKeyInfo), Profile: pki.CAProfile{
		NotBefore: time.Now(), NotAfter: time.Now().AddDate(1, 0, 0), PermittedIPs: site.Ranges(),
	}})
	require.NoError(t, err)
	require.ErrorContains(t, v.Import(sibling), "overlaps")
	isolated.CAs[site.ID()] = site
	dst := &Vault{CAs: map[string]Authority{}}
	require.ErrorContains(t, dst.Restore(isolated, nil), "overlaps")
	require.Empty(t, dst.CAs)
	require.Error(t, site.SetKey(node.Key, "secret", "other"))
	require.NoError(t, site.SetKey(external.Profile.Key, "", "other"))
	require.NoError(t, v.Import(site))
	req, _ := request(t, v, site, node, "ed25519")
	require.False(t, netip.MustParsePrefix("10.13.0.0/28").Contains(req.Member.IPv4))
	require.False(t, netip.MustParsePrefix("10.13.0.0/26").Contains(v.Suggest(cluster).IPv4))
	req.Member.Groups = []string{"Admin"}
	_, _, err = v.Prepare(req)
	require.Error(t, err)
	req.Member.Groups = []string{"Ops"}
	req.Config = []byte("anycast_ips: [10.13.0.6]")
	_, _, err = v.Prepare(req)
	require.Error(t, err)
	req.Config = cluster.Config
	req.Expires = time.Now().AddDate(4, 0, 0)
	_, err = v.Issue(req, "secret", "invalid")
	require.Error(t, err)
	require.Empty(t, v.History)
	signed, err := v.Issue(req, "secret", "other")
	require.NoError(t, err)
	require.True(t, signed.Expires.Equal(site.Chain[0].NotAfter))
	require.Error(t, v.Reserve(cluster.ID(), "other", signed.Member.Addresses))
	require.Equal(t, site.ID(), signed.GrantID)
	for _, a := range []Authority{site, node, root} {
		_, err = v.ReviewRemoval(a.ID())
		require.ErrorIs(t, err, i18n.Problem{Code: "ca.inUse"})
	}
	for _, a := range []Authority{cluster, node, root} {
		plan, err := v.ReviewRemoval(a.ID())
		require.NoError(t, err)
		require.NoError(t, plan.Apply(v))
	}
	require.Empty(t, v.History)
	require.Empty(t, v.CAs)
}

func TestCredentialBudget(t *testing.T) {
	v, cluster, root := testAuthorities(t, "ml-dsa-87", 1)
	node := identityCA(t, v, root, "ml-dsa-87")
	req, _ := request(t, v, cluster, node, "ml-dsa-87")
	node.CRL = []string{"https://example.org/" + strings.Repeat("a", 64<<10)}
	v.CAs[node.ID()] = node
	_, err := v.Issue(req, "secret", "secret")
	require.ErrorContains(t, err, "identity chain")
	identity := Request{Record: Record{Name: req.Name, IdentityID: node.ID(), CSR: req.CSR, Expires: req.Expires}, Approved: req.Approved}
	_, err = v.Issue(identity, "secret", "")
	require.ErrorContains(t, err, "identity chain")
	require.Empty(t, v.History)
	node.CRL = nil
	v.CAs[node.ID()] = node
	_, err = v.Issue(req, "secret", "secret")
	require.NoError(t, err)
}

func TestChaosIssuerCommit(t *testing.T) {
	v, cluster, root := testAuthorities(t, "ed25519", 1)
	node := identityCA(t, v, root, "ed25519")
	store := Store{Dir: t.TempDir()}
	_, err := store.Update(func(dst *Vault) error { dst.CAs = v.CAs; return nil })
	require.NoError(t, err)
	req, _ := request(t, v, cluster, node, "ed25519")
	save := func(v *Vault) error { _, err := v.Issue(req, "secret", "secret"); return err }
	_, _, err = v.Prepare(req)
	require.NoError(t, err)

	// A second operator takes the selected key offline after review.
	_, err = store.Update(func(v *Vault) error {
		public := node
		public.Key = nil
		v.CAs[node.ID()] = public
		return nil
	})
	require.NoError(t, err)
	_, err = store.Update(save)
	require.ErrorContains(t, err, "identity signer required")
	_, err = store.Update(func(v *Vault) error { return v.Import(node) })
	require.NoError(t, err)

	fail := errors.New("cancel commit")
	_, err = store.Update(func(v *Vault) error {
		if err := save(v); err != nil {
			return err
		}
		return fail
	})
	require.ErrorIs(t, err, fail)
	removal, err := v.ReviewRemoval(cluster.ID())
	require.NoError(t, err)
	var wins atomic.Int32
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			if _, err := store.Update(save); err == nil {
				wins.Add(1)
			}
		})
	}
	wg.Wait()
	require.Equal(t, int32(1), wins.Load())
	_, err = store.Update(removal.Apply)
	require.ErrorIs(t, err, i18n.Problem{Code: "workspace.changed"})
	stored, err := store.Load()
	require.NoError(t, err)
	require.Len(t, stored.History, 1)
	require.Equal(t, node.ID(), stored.History[0].IdentityID)
	removal, err = stored.ReviewRemoval(cluster.ID())
	require.NoError(t, err)
	require.Equal(t, 1, removal.RecordCount())
	stored, err = store.Update(removal.Apply)
	require.NoError(t, err)
	require.Empty(t, stored.History)
	require.NotContains(t, stored.CAs, cluster.ID())
}

func TestInspectionErrors(t *testing.T) {
	for _, tc := range []struct{ input, code, field string }{
		{"", "ca.emptyFile", ""},
		{"unrelated text pki: config", "ca.unknownInput", ""},
		{"\x30\x82\x01", "ca.unknownInput", ""},
		{"-----BEGIN PRIVATE KEY-----\nsecret", "ca.privateKey", ""},
		{"-----BEGIN CERTIFICATE REQUEST-----\ntruncated", "ca.invalidCSR", ""},
		{"-----BEGIN CERTIFICATE-----\ntruncated", "ca.invalidCert", ""},
		{"interface: {mode: vpn}", "ca.noCertificates", ""},
		{`"pki": {cert: node.pem}`, "ca.invalidConfig", ""},
		{"pki:\n  grant: |\n    -----BEGIN CERTIFICATE-----\n    truncated", "ca.invalidConfigCert", "pki.grant"},
	} {
		_, err := Inspect(strings.NewReader(tc.input))
		require.ErrorIs(t, err, i18n.Problem{Code: tc.code, Value: tc.field})
	}
}

func TestImportedRootAndSplitIssuance(t *testing.T) {
	source, cluster, _ := testAuthorities(t, "ed25519", 1)
	root := source.CAs[cluster.RootID()]
	v := &Vault{CAs: map[string]Authority{}}
	for _, a := range []Authority{cluster, root} {
		bundle, err := pki.ParseCertificatesPEM(pki.EncodeCertificatesPEM(a.Chain))
		require.NoError(t, err)
		imported, err := ParseAuthority(bundle, time.Now())
		require.NoError(t, err)
		require.NoError(t, imported.SetKey(a.Key, "secret", "rotated"))
		require.NoError(t, v.Import(imported))
	}
	req, local := request(t, v, cluster, root, "ml-dsa-44")
	inspection, err := Inspect(bytes.NewReader(req.CSR))
	require.NoError(t, err)
	require.Equal(t, local.RequestFingerprint(), req.Approved.String())
	corrupted := bytes.Clone(inspection.CSR.Raw)
	corrupted[len(corrupted)-1] ^= 1
	for _, data := range [][]byte{corrupted, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: corrupted})} {
		_, err = Inspect(bytes.NewReader(data))
		require.ErrorIs(t, err, i18n.Problem{Code: "error.signature"})
	}
	bad := req
	bad.IdentityID = cluster.ID()
	_, _, err = v.Prepare(bad)
	require.ErrorContains(t, err, "identity signer required")
	bad.IdentityID = ""
	_, _, err = v.Prepare(bad)
	require.Error(t, err)
	bad = req
	bad.Approved[0] ^= 1
	_, _, err = v.Prepare(bad)
	require.Error(t, err)
	identity, err := v.Issue(Request{Record: Record{Name: req.Name, IdentityID: root.ID(), CSR: local.CSR, Expires: req.Expires}, Approved: req.Approved}, "rotated", "")
	require.NoError(t, err)
	req.IdentityID = ""
	req.Config = nil
	grant, err := v.Issue(req, "", "rotated")
	require.NoError(t, err)
	delivery := service.Profile{Node: pki.EncodeCertificatesPEM(identity.Inspection(v).Node), Grant: pki.EncodeCertificatesPEM(grant.Inspection(v).Grant), Root: pki.EncodeCertificatesPEM(root.Chain), Config: cluster.Config, Key: local.Profile.Key}
	signed, err := delivery.ExportSigned()
	require.NoError(t, err)
	require.NotContains(t, string(signed), "PRIVATE KEY")
	full, err := delivery.ExportYAML()
	require.NoError(t, err)
	inspected, err := Inspect(bytes.NewReader(full))
	require.NoError(t, err)
	require.NotContains(t, string(inspected.Config), "PRIVATE KEY")
	inspected, err = Inspect(bytes.NewReader(signed))
	require.NoError(t, err)
	require.NoError(t, inspected.Verify(cluster, time.Now()))
	require.Error(t, inspected.Verify(root, time.Now()))
	require.Error(t, inspected.Verify(cluster, req.Expires.Add(time.Second)))
	for _, data := range [][]byte{root.Chain[0].Raw, delivery.Node, delivery.Grant, pki.EncodeCertificatesPEM(cluster.Chain)} {
		item, err := Inspect(bytes.NewReader(data))
		require.NoError(t, err)
		anchor := root
		if len(item.Grant) > 0 {
			anchor = cluster
		}
		require.NoError(t, item.Verify(anchor, time.Now()))
	}
	received, err := profile.Import(t.Context(), bytes.NewReader(signed), &local)
	require.NoError(t, err)
	require.Equal(t, req.Approved, received.Info.Member.ID)
	other, err := profile.NewRequest("Bob", "ed25519", "protected")
	require.NoError(t, err)
	_, err = profile.Import(t.Context(), bytes.NewReader(signed), &other)
	require.Error(t, err)
	renew := Request{Record: identity, Approved: req.Approved}
	_, _, err = v.Prepare(renew)
	require.Error(t, err)
	renew.Previous = identity.ID()
	next, err := v.Issue(renew, "rotated", "")
	require.NoError(t, err)
	current, archived := v.Issuances()
	require.Len(t, current, 2)
	require.Equal(t, next.ID(), current[0].ID())
	require.Equal(t, grant.ID(), current[1].ID())
	require.Len(t, archived, 1)
	require.Equal(t, identity.ID(), archived[0].ID())
	backup, err := v.Backup()
	require.NoError(t, err)
	copy, err := ReadBackup(backup)
	require.NoError(t, err)
	restored := &Vault{CAs: map[string]Authority{}}
	pass := map[string]string{"": "rotated"}
	require.NoError(t, restored.Restore(copy, pass))
	require.Len(t, restored.History, 3)
	copy.History[1].Grant = identity.Node
	target := &Vault{CAs: map[string]Authority{}}
	require.Error(t, target.Restore(copy, pass))
	require.Empty(t, target.History)
	require.Empty(t, target.CAs)
}

func TestTemplateAndDelegation(t *testing.T) {
	v, cluster, node := testAuthorities(t, "ed25519", 1)
	now := time.Now().UTC().Truncate(time.Second)
	signer, err := node.Unlock("secret")
	require.NoError(t, err)
	second, err := v.CreateChild(signer, CARequest{
		Name: "Lab", Password: "new", Algorithm: "p256",
		Profile: pki.CAProfile{NotBefore: now, NotAfter: now.AddDate(3, 0, 0), PermittedIPs: cluster.Ranges(), Scope: &pki.Scope{Cluster: true, Network: "lab", RoutedPrefixes: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, AnycastPools: cluster.Scope().AnycastPools}},
	})
	require.NoError(t, err)
	require.Equal(t, cluster.RootID(), second.RootID())
	_, _, unrelated := testAuthorities(t, "ed25519", 1)
	require.NoError(t, v.Import(unrelated))
	crossRoot, _ := request(t, v, second, unrelated, "ed25519")
	_, _, err = v.Prepare(crossRoot)
	require.ErrorContains(t, err, "unrelated signing roots")
	template := []byte("static_peers: [udp://127.0.0.1:4242]")
	require.NoError(t, second.SetTemplate(template))
	clear(template)
	require.Error(t, second.SetTemplate([]byte("interface: {mtu: 300}")))
	require.Error(t, second.SetTemplate([]byte("probe: {interval: -1s}")))
	v.CAs[second.ID()] = second
	req, _ := request(t, v, second, node, "ed25519")
	req.Member.AnycastIPs = []netip.Addr{netip.MustParseAddr("10.13.0.10")}
	req.Member.RoutedPrefixes = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/26")}
	listen := &service.ListenerConfig{Endpoints: service.Endpoints{UDP: []netip.AddrPort{netip.MustParseAddrPort("0.0.0.0:4242")}}}
	deployment := service.Profile{Config: req.Config, Overrides: service.NodeOverrides{
		Listen:        listen,
		Announcements: &service.RouteAnnouncements{AnycastIPs: req.Member.AnycastIPs, Prefixes: req.Member.RoutedPrefixes},
	}}
	req.Config, err = deployment.ExportTemplate(nil)
	require.NoError(t, err)
	signed, err := v.Issue(req, "secret", "new")
	require.NoError(t, err)
	info, err := service.InspectTemplate(&service.Profile{Config: signed.Config}, second.Plan(), signed.Member)
	require.NoError(t, err)
	require.Equal(t, req.Member.AnycastIPs, info.AnycastIPs)
	settings := info.Settings(service.NodeOverrides{})
	require.Equal(t, req.Member.RoutedPrefixes, settings.Announcements.Prefixes)
	clear(req.Member.AnycastIPs)
	clear(req.Member.RoutedPrefixes)
	require.NoError(t, v.History[len(v.History)-1].verify(v))
	require.Equal(t, listen, settings.Listen)
	require.Len(t, info.Entrypoints, 1)
	_, err = v.ReviewRemoval(node.ID())
	require.ErrorIs(t, err, i18n.Problem{Code: "ca.inUse"})
	plan, err := v.ReviewRemoval(second.ID())
	require.NoError(t, err)
	require.NoError(t, v.Reserve(cluster.ID(), "Remote", req.Member.Addresses))
	require.NotEqual(t, req.Member.Addresses, v.Suggest(cluster))
	require.NoError(t, plan.Apply(v))
	require.Len(t, v.History, 1)
	require.Equal(t, "Remote", v.History[0].Name)
	backup, err := v.Backup()
	require.NoError(t, err)
	stored, err := ReadBackup(backup)
	require.NoError(t, err)
	require.Len(t, stored.History, 1)
	require.Equal(t, req.Member.Addresses, stored.History[0].Member.Addresses)
	require.Error(t, stored.Reserve(cluster.ID(), "Conflict", req.Member.Addresses))
}

func BenchmarkIssuerBackup(b *testing.B) {
	v, cluster, root := testAuthorities(b, "ml-dsa-87", 1)
	node := identityCA(b, v, root, "ml-dsa-87")
	req, _ := request(b, v, cluster, node, "ml-dsa-44")
	for i := range 10 {
		req.Name = fmt.Sprintf("Alice%d", i)
		signed, err := v.Issue(req, "secret", "secret")
		require.NoError(b, err)
		req.Previous = signed.ID()
	}
	b.ReportAllocs()
	for b.Loop() {
		data, err := v.Backup()
		if err != nil {
			b.Fatal(err)
		}
		b.ReportMetric(float64(len(data)), "zip-B")
	}
}

func TestBackupReferences(t *testing.T) {
	v, cluster, root := testAuthorities(t, "ed25519", 1)
	req, _ := request(t, v, cluster, root, "ed25519")
	req.Config = bytes.Clone(cluster.Config)
	for range 3 {
		r, err := v.Issue(req, "secret", "secret")
		require.NoError(t, err)
		req.Previous = r.ID()
	}
	req.Config[0] = '!'
	data, err := v.Backup()
	require.NoError(t, err)
	files, err := workspace.Unzip(data)
	require.NoError(t, err)
	for name, raw := range files {
		if strings.HasSuffix(name, "/node.csr") {
			raw[0] ^= 1
			break
		}
	}
	_, err = ReadFiles(files.Sub("authorities"))
	require.Error(t, err)
	restored, err := ReadBackup(data)
	require.NoError(t, err)
	require.Equal(t, cluster.Config, restored.History[0].Config)
	restored.History[2].Previous = restored.History[0].ID()
	dst := &Vault{CAs: map[string]Authority{}}
	require.Error(t, dst.Restore(restored, map[string]string{"": "secret"}))
	require.Empty(t, dst.History)
	require.Empty(t, dst.CAs)
}
