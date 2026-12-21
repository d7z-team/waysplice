package ui

import (
	"bytes"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"net/netip"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/client/internal/backup"
	"gopkg.d7z.net/waysplice/client/internal/issuer"
	"gopkg.d7z.net/waysplice/client/internal/profile"
	"gopkg.d7z.net/waysplice/pki"
	"gopkg.d7z.net/waysplice/service"

	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/test"
	"fyne.io/fyne/v2/widget"
	"github.com/stretchr/testify/require"
)

func submitPage(t *testing.T, c *client) {
	t.Helper()
	test.Tap(c.page.submit)
	synctest.Wait()
	require.False(t, c.busy)
	if c.page != nil && c.page.message != nil && c.page.message.Visible() {
		t.Fatal(c.page.message.Text)
	}
}

func TestRSARequest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := editingClient(t)
		c.store.Dir = t.TempDir()
		c.newRequest()
		form := c.window.Canvas().Overlays().Top()
		controls[*formEntry](form)[0].SetText("Branch")
		controls[*widget.Select](form)[0].SetSelected("RSA-3072")
		test.Tap(button(t, form, c.T("action.create")))
		synctest.Wait()
		saved, err := c.store.Load(t.Context())
		require.NoError(t, err)
		require.Len(t, saved, 1)
		csr, err := pki.ParseCSR(saved[0].CSR)
		require.NoError(t, err)
		key, ok := csr.PublicKey.(*rsa.PublicKey)
		require.True(t, ok)
		require.Equal(t, 3072, key.N.BitLen())
	})
}

func TestPublicCARevocationURLs(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := editingClient(t)
		c.store.Dir = t.TempDir()
		key, err := pki.GenerateKey("ed25519")
		require.NoError(t, err)
		root, err := pki.CreateRoot(key, pki.CAProfile{
			Subject: pkix.Name{CommonName: "HQ"}, NotBefore: time.Now(), NotAfter: time.Now().AddDate(1, 0, 0),
		})
		require.NoError(t, err)
		s := signing{client: c, Vault: &issuer.Vault{}}
		require.NoError(t, s.importCA(pki.EncodeCertificatesPEM([]*x509.Certificate{root})))
		controls[*widget.Accordion](c.page.content)[0].Open(0)
		fields := controls[*formEntry](c.page.content)
		require.False(t, c.page.dirty())
		const crl = "https://example.org/crl/office,west"
		fields[0].SetText(crl)
		require.True(t, c.page.dirty())
		fields[1].SetText("https://example.org/ocsp")
		submitPage(t, c)
		v, err := (issuer.Store{Dir: c.store.Dir}).Load()
		require.NoError(t, err)
		a := v.CAs[issuer.Fingerprint(root)]
		require.Equal(t, []string{crl}, a.CRL)
		require.Equal(t, []string{"https://example.org/ocsp"}, a.OCSP)
		require.False(t, a.CanSign(time.Now()))
	})
}

func TestLocalMemberEnrollment(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := editingClient(t)
		c.records = nil
		c.store.Dir = t.TempDir()
		c.showHome()
		tap := func(key string) { test.Tap(button(t, c.page.content, c.T(key))) }
		test.Tap(button(t, c.window.Content(), c.T("ca.title")))
		synctest.Wait()
		tap("ca.newRoot")
		test.Tap(controls[*widget.Check](c.page.content)[0])
		fields := controls[*formEntry](c.page.content)
		fields[0].SetText("HQ")
		for _, input := range fields {
			if input.PlaceHolder == c.T("ca.clusterName") {
				input.SetText("Office")
			}
			if input.Password {
				input.SetText("password")
			}
		}
		submitPage(t, c)
		tap("ca.template")
		tapRow(t, c.page.content, c.T("paths.listen"))
		controls[*widget.RadioGroup](c.page.content)[0].SetSelected(c.T("listen.explicit"))
		tap("action.add")
		controls[*formEntry](c.page.content)[0].SetText("udp://0.0.0.0:4242")
		submitPage(t, c)
		submitPage(t, c)
		tapRow(t, c.page.content, c.T("settings.title"))
		modes := controls[*widget.RadioGroup](c.page.content)
		modes[0].SetSelected(c.T("network.forward"))
		submitPage(t, c)
		submitPage(t, c)
		tap("ca.enroll")
		tap("ca.local")
		popup := c.window.Canvas().Overlays().Top()
		requestFields := controls[*formEntry](popup)
		requestFields[0].SetText("Alice")
		requestFields[1].SetText("alice secret")
		test.Tap(button(t, popup, c.T("action.create")))
		require.Empty(t, c.records)
		requestFields[2].SetText("alice secret")
		test.Tap(button(t, popup, c.T("action.create")))
		synctest.Wait()
		require.Len(t, c.records, 1)
		pending := c.records[0]
		require.True(t, pending.Locked())
		csr, err := pki.ParseCSR(pending.CSR)
		require.NoError(t, err)
		require.Equal(t, x509.MLDSA44, csr.SignatureAlgorithm)
		for _, input := range controls[*formEntry](c.page.content) {
			if input.PlaceHolder == c.T("identity.groups") {
				input.SetText("Ops, QA")
			}
		}
		submitPage(t, c)
		controls[*formEntry](c.page.content)[0].SetText("password")
		submitPage(t, c)
		submitPage(t, c)
		saved, err := c.store.Load(t.Context())
		require.NoError(t, err)
		require.Len(t, saved, 1)
		require.Equal(t, pending.Profile.Key, saved[0].Profile.Key)
		require.Equal(t, service.ModeForward, saved[0].Profile.Mode)
		require.Equal(t, []netip.AddrPort{netip.MustParseAddrPort("0.0.0.0:4242")}, saved[0].Settings().Listen.UDP)
		require.Nil(t, saved[0].Profile.Overrides.Listen)
		require.Equal(t, []string{"Ops", "QA"}, saved[0].Info.Member.Groups)
		vault, err := (issuer.Store{Dir: c.store.Dir}).Load()
		require.NoError(t, err)
		require.Len(t, vault.History, 1)
		require.Len(t, vault.CAs, 2)
		for _, ca := range vault.CAs {
			key, ok := ca.Chain[0].PublicKey.(*mldsa.PublicKey)
			require.True(t, ok)
			require.Equal(t, mldsa.MLDSA87(), key.Parameters())
		}
		require.Equal(t, "HQ", vault.CAs[vault.History[0].IdentityID].Name)
		require.Equal(t, "Office", vault.CAs[vault.History[0].GrantID].Name)
		require.Equal(t, vault.History[0].Member, saved[0].Info.Member)
		req, err := profile.NewRequest("External", "ed25519", "")
		require.NoError(t, err)
		tapRow(t, c.nav.sidebar, c.T("ca.title"))
		synctest.Wait()
		tapRow(t, c.page.content, "Office")
		tap("ca.enroll")
		input := controls[*formEntry](c.page.content)[0]
		input.SetText("bad CSR")
		test.Tap(c.page.submit)
		require.True(t, c.page.message.Visible())
		input.SetText(string(req.CSR))
		submitPage(t, c)
		controls[*formEntry](c.page.content)[0].SetText("Bob")
		submitPage(t, c)
		require.True(t, c.page.submit.Disabled())
		test.Tap(controls[*widget.Check](c.page.content)[0])
		require.False(t, c.page.submit.Disabled())
		controls[*formEntry](c.page.content)[0].SetText("password")
		submitPage(t, c)
		vault, err = (issuer.Store{Dir: c.store.Dir}).Load()
		require.NoError(t, err)
		require.Len(t, vault.History, 2)
		require.True(t, slices.ContainsFunc(vault.History, func(r issuer.Record) bool { return req.RequestFingerprint() == r.Member.ID.String() }))
		data, err := backup.Export(t.Context(), c.store.Dir)
		require.NoError(t, err)
		dest := profile.Store{Dir: t.TempDir()}
		networks, err := backup.Import(t.Context(), dest.Dir, data)
		require.NoError(t, err)
		require.Len(t, networks, 1)
		require.Equal(t, pending.Profile.Key, networks[0].Profile.Key)
		require.Equal(t, saved[0].Info.Member, networks[0].Info.Member)
		clone, err := (issuer.Store{Dir: dest.Dir}).Load()
		require.NoError(t, err)
		require.Len(t, clone.History, 2)
		require.Equal(t, vault.CAs[vault.History[0].IdentityID].Key, clone.CAs[vault.History[0].IdentityID].Key)
		require.Len(t, c.records, 1)
	})
}

func TestSiteIssuanceWithOfflineRoot(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := editingClient(t)
		c.store.Dir = t.TempDir()
		c.openSigning()
		synctest.Wait()
		store := issuer.Store{Dir: c.store.Dir}
		create := func(role issuer.Role, name string) {
			t.Helper()
			title := c.T("ca.child", c.T("ca."+string(role)))
			if role == issuer.Root {
				title = c.T("ca.newRoot")
			}
			test.Tap(button(t, c.page.content, title))
			for _, input := range controls[*formEntry](c.page.content) {
				switch {
				case input.Password:
					input.SetText("secret")
				case input.PlaceHolder == c.T("ca.name"):
					input.SetText(name)
				case input.PlaceHolder == "IPv4 / CIDR":
					input.SetText("10.13.0.0/24")
					if role == issuer.Site {
						input.SetText("10.13.0.0/26")
					}
				case input.PlaceHolder == "IPv6 / CIDR":
					input.SetText("fd13::/64")
					if role == issuer.Site {
						input.SetText("fd13::/112")
					}
				}
			}
			if role == issuer.Site {
				controls[*widget.Accordion](c.page.content)[0].Open(0)
				for _, input := range controls[*formEntry](c.page.content) {
					if input.PlaceHolder == c.T("identity.groups") {
						input.SetText("Ops")
					}
				}
			}
			submitPage(t, c)
		}
		create(issuer.Root, "HQ")
		v, err := store.Load()
		require.NoError(t, err)
		require.Len(t, v.CAs, 1)
		create(issuer.Identity, "Staff")
		c.popPages(c.page.parent)
		tapRow(t, c.page.content, "HQ")
		create(issuer.Cluster, "Office")
		create(issuer.Site, "Branch")
		c.popPages(c.page.parent)
		tapRow(t, c.page.content, "HQ")
		tapRow(t, c.page.content, c.T("ca.actions"))
		overlays := c.window.Canvas().Overlays()
		tapMenuItem(t, controls[*widget.PopUpMenu](overlays.Top())[0], c.T("ca.removeKey"))
		test.Tap(button(t, overlays.Top(), c.T("ca.removeKey")))
		synctest.Wait()
		c.popPages(c.page.parent)
		tapRow(t, c.page.content, "Branch")
		test.Tap(button(t, c.page.content, c.T("ca.enroll")))
		req, err := profile.NewRequest("External", "ml-dsa-44", "")
		require.NoError(t, err)
		controls[*formEntry](c.page.content)[0].SetText(string(req.CSR))
		submitPage(t, c)
		controls[*formEntry](c.page.content)[0].SetText("Alice")
		groups := controls[*widget.CheckGroup](c.page.content)[0]
		test.Tap(controls[*widget.Check](groups)[0])
		submitPage(t, c)
		test.Tap(controls[*widget.Check](c.page.content)[0])
		controls[*formEntry](c.page.content)[0].SetText("secret")
		submitPage(t, c)
		v, err = store.Load()
		require.NoError(t, err)
		require.Len(t, v.History, 1)
		record := v.History[0]
		require.Equal(t, "Branch", v.CAs[record.GrantID].Name)
		require.Equal(t, "Staff", v.CAs[record.IdentityID].Name)
		require.Equal(t, "Office", v.CAs[record.ClusterID].Name)
		require.Empty(t, v.CAs[v.CAs[record.ClusterID].RootID()].Key)
		require.True(t, netip.MustParsePrefix("10.13.0.0/26").Contains(record.Member.IPv4))
		require.Equal(t, []string{"Ops"}, record.Member.Groups)
		test.Tap(button(t, c.page.content, c.T("ca.reissue")))
		test.Tap(button(t, c.page.content, c.T("ca.override")))
		tapRow(t, c.page.content, c.T("relay.title"))
		controls[*widget.Check](c.page.content)[0].SetChecked(true)
		submitPage(t, c)
		submitPage(t, c)
		groups = controls[*widget.CheckGroup](c.page.content)[0]
		test.Tap(controls[*widget.Check](groups)[0])
		submitPage(t, c)
		controls[*formEntry](c.page.content)[0].SetText("secret")
		submitPage(t, c)
		v, err = store.Load()
		require.NoError(t, err)
		require.Len(t, v.History, 2)
		require.Equal(t, record.ID(), v.History[1].Previous)
		require.Equal(t, record.GrantID, v.History[1].GrantID)
		require.Equal(t, record.Member.Addresses, v.History[1].Member.Addresses)
		require.Empty(t, v.History[1].Member.Groups)
		session := signing{client: c, Vault: v}
		c.records = []profile.Record{req}
		require.NotNil(t, session.localRecord(v.History[1]))
		reissued := v.History[1].Inspection(v)
		local, err := profile.ImportProfile(t.Context(), reissued.Profile(false), &req)
		require.NoError(t, err)
		require.True(t, local.Settings().Relay)
		original, err := profile.ImportProfile(t.Context(), record.Inspection(v).Profile(false), &req)
		require.NoError(t, err)
		replacement, err := profile.ImportProfile(t.Context(), reissued.Profile(true), &original)
		require.NoError(t, err)
		require.False(t, replacement.Settings().Relay)
		next, err := original.UpdateProfile(t.Context(), reissued.Profile(false))
		require.NoError(t, err)
		require.Equal(t, profile.Reconnect, original.ChangeTo(next))
		require.True(t, next.Settings().Relay)
		local.Profile.Grant = bytes.ReplaceAll(local.Profile.Grant, []byte("\n"), []byte("\r\n"))
		c.records = []profile.Record{local}
		require.Nil(t, session.localRecord(v.History[1]))
	})
}

func TestGrantSuggestionsUseIssuanceHistory(t *testing.T) {
	c := editingClient(t)
	c.activeID = "template"
	c.update.Result.Paths = []waysplice.PathStatus{{AuthorizedUntil: time.Now().Add(time.Hour), Groups: []string{"NetworkOnly"}}}
	s := signing{client: c, Vault: &issuer.Vault{History: []issuer.Record{
		{ClusterID: "lab", Member: pki.Identity{Groups: []string{"Ops"}}},
		{ClusterID: "office", Member: pki.Identity{Groups: []string{"Other"}}},
	}}}
	body := container.NewVBox()
	_, groups := s.grantGroups(body, issuer.Authority{Role: issuer.Cluster, ClusterID: "lab"}, nil)
	suggestions := controls[*widget.Select](body)
	require.Len(t, suggestions, 1)
	require.Equal(t, []string{"Ops"}, suggestions[0].Options)
	suggestions[0].SetSelected("Ops")
	require.Equal(t, []string{"Ops"}, groups())
	active, _ := c.ruleGroups(profile.Record{ID: c.activeID}, nil)
	require.Equal(t, []string{"NetworkOnly"}, active.Options)
}
