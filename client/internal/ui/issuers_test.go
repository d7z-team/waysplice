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
	"gopkg.d7z.net/waysplice/examples/demo"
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

func dismissInputError(t *testing.T, c *client, title, message string) {
	t.Helper()
	dialog := c.window.Canvas().Overlays().Top().(*modal)
	require.Equal(t, c.T(title), dialog.title.Text)
	require.Equal(t, message, labelText(dialog.scroll.Content))
	test.Tap(dialog.cancel)
}

func TestInspectClipboardRetry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := editingClient(t)
		s := newSigning(c, &issuer.Vault{})
		s.home()
		home := c.page
		for _, tc := range []struct{ text, message string }{
			{"  ", "import.empty"},
			{"/java:21", "ca.unknownInput"},
		} {
			pasteInput(t, c, "ca.inspect", []byte(tc.text))
			require.Same(t, home, c.page)
			dismissInputError(t, c, "ca.inspectFailed", c.T(tc.message))
		}
		req, err := profile.NewRequest("Alice", "ed25519", "")
		require.NoError(t, err)
		pasteInput(t, c, "ca.inspect", req.CSR)
		require.NotSame(t, home, c.page)
		require.Contains(t, labelText(c.page.content), c.T("ca.csrVerified"))
		require.Empty(t, s.CAs)
		require.Empty(t, s.History)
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
		s := newSigning(c, &issuer.Vault{})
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

func pasteInput(t *testing.T, c *client, action string, data []byte) {
	t.Helper()
	c.app.Clipboard().SetContent(string(data))
	test.Tap(button(t, c.page.content, c.T(action)))
	test.Tap(button(t, c.window.Canvas().Overlays().Top(), c.T("import.paste")))
	synctest.Wait()
}

func issueExternalCSR(t *testing.T, c *client, request profile.Record, passwords ...string) {
	t.Helper()
	pasteInput(t, c, "ca.csr", request.CSR)
	controls[*formEntry](c.page.content)[0].SetText(request.Name)
	submitPage(t, c)
	require.True(t, c.page.submit.Disabled())
	test.Tap(controls[*widget.Check](c.page.content)[0])
	require.False(t, c.page.submit.Disabled())
	fields := controls[*formEntry](c.page.content)
	for i, password := range passwords {
		fields[i].SetText(password)
	}
	submitPage(t, c)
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
		c.popPages(c.page.parent)
		tap("ca.enroll")
		tap("ca.requestLocal")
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
		test.Tap(c.page.cancel)
		tapRow(t, c.page.content, pending.Name)
		require.Len(t, c.records, 1)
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
		tap("ca.enroll")
		sources := c.page
		pasteInput(t, c, "ca.csr", []byte("bad CSR"))
		require.Same(t, sources, c.page)
		dismissInputError(t, c, "import.failed", c.T("ca.invalidCSR"))
		req.Name = "Bob"
		issueExternalCSR(t, c, req, "password")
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
		test.Tap(button(t, c.page.content, c.T("ca.enroll")))
		pickers := controls[*widget.Select](c.page.content)
		require.Equal(t, -1, pickers[0].SelectedIndex())
		require.True(t, pickers[1].Disabled())
		pickers[0].SetSelectedIndex(0)
		req, err := profile.NewRequest("External", "ml-dsa-44", "")
		require.NoError(t, err)
		pasteInput(t, c, "ca.csr", req.CSR)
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
		session := newSigning(c, v)
		c.records = []profile.Record{req}
		reissued := v.History[1].Inspection(v).Profile()
		require.NotNil(t, session.localRecipient(v.History[1], reissued))
		local, err := profile.ImportProfile(t.Context(), reissued, &req)
		require.NoError(t, err)
		require.True(t, local.Settings().Relay)
		original, err := profile.ImportProfile(t.Context(), record.Inspection(v).Profile(), &req)
		require.NoError(t, err)
		replacement, err := profile.ImportProfile(t.Context(), service.Profile{Node: reissued.Node, Grant: reissued.Grant}, &original)
		require.NoError(t, err)
		require.False(t, replacement.Settings().Relay)
		next, err := original.UpdateProfile(t.Context(), reissued)
		require.NoError(t, err)
		require.Equal(t, profile.Reconnect, original.ChangeTo(next))
		require.True(t, next.Settings().Relay)
		local.Profile.Grant = bytes.ReplaceAll(local.Profile.Grant, []byte("\n"), []byte("\r\n"))
		c.records = []profile.Record{local}
		require.Nil(t, session.localRecipient(v.History[1], reissued))
		c.records[0], err = profile.ImportProfile(t.Context(), service.Profile{Node: original.Profile.Node, Grant: reissued.Grant}, &original)
		require.NoError(t, err)
		require.Same(t, &c.records[0], session.localRecipient(v.History[1], reissued))
	})
}

func TestGrantSuggestionsUseIssuanceHistory(t *testing.T) {
	c := editingClient(t)
	c.activeID = "template"
	c.update.Result.Paths = []waysplice.PathStatus{{AuthorizedUntil: time.Now().Add(time.Hour), Groups: []string{"NetworkOnly"}}}
	s := newSigning(c, &issuer.Vault{History: []issuer.Record{
		{ClusterID: "lab", Member: pki.Identity{Groups: []string{"Ops"}}},
		{ClusterID: "office", Member: pki.Identity{Groups: []string{"Other"}}},
	}})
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

func signingAuthority(t *testing.T, signer pki.Issuer, password string) issuer.Authority {
	t.Helper()
	ca, err := issuer.ParseAuthority(signer.Chain, time.Now())
	require.NoError(t, err)
	ca.Key, err = pki.EncodeKeyPEM(signer.Signer, password)
	require.NoError(t, err)
	return ca
}

func TestChangeMemberGrantIssuer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := editingClient(t)
		c.store.Dir = t.TempDir()
		store := issuer.Store{Dir: c.store.Dir}
		var grants, roots []issuer.Authority
		v, err := store.Update(func(v *issuer.Vault) error {
			for i := range 3 {
				root, grant, err := demo.NewIssuers()
				require.NoError(t, err)
				a := signingAuthority(t, grant, "grant")
				require.NoError(t, v.Import(a))
				grants = append(grants, a)
				if i == 2 {
					continue
				}
				parent := signingAuthority(t, root, "root")
				require.NoError(t, v.Import(parent))
				roots = append(roots, parent)
			}
			return v.SetTemplate(grants[1].ID(), []byte("interface: {mode: netstack}\ntransport: {listen: {automatic: true}}"))
		})
		require.NoError(t, err)
		s := newSigning(c, v)
		s.home()
		test.Tap(button(t, c.page.content, c.T("ca.enroll")))
		pickers := controls[*widget.Select](c.page.content)
		grant, identity := pickers[0], pickers[1]
		grant.SetSelected(s.caLabel(grants[0], true))
		require.Equal(t, []string{s.caLabel(roots[0], true)}, identity.Options)
		grant.SetSelected(s.caLabel(grants[2], true))
		require.True(t, identity.Disabled())
		require.Empty(t, identity.Selected)
		grant.SetSelected(s.caLabel(grants[1], true))
		require.False(t, identity.Disabled())
		require.Equal(t, []string{s.caLabel(roots[1], true)}, identity.Options)

		request, err := profile.NewRequest("Alice", "ed25519", "")
		require.NoError(t, err)
		issueExternalCSR(t, c, request, "root", "grant")
		saved, err := store.Load()
		require.NoError(t, err)
		require.Len(t, saved.History, 1)
		record := saved.History[0]
		require.Equal(t, grants[1].ID(), record.GrantID)
		require.Equal(t, roots[1].ID(), record.IdentityID)
		imported, err := profile.ImportProfile(t.Context(), record.Inspection(saved).Profile(), &request)
		require.NoError(t, err)
		require.Equal(t, service.ModeForward, imported.Info.Mode)
	})
}

func TestMemberIssuerSelection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := editingClient(t)
		c.store.Dir = t.TempDir()
		root, grant, err := demo.NewIssuers()
		require.NoError(t, err)
		cluster := signingAuthority(t, grant, "grant")
		store := issuer.Store{Dir: c.store.Dir}
		var selected issuer.Authority
		v, err := store.Update(func(v *issuer.Vault) error {
			require.NoError(t, v.Import(signingAuthority(t, root, "root")))
			require.NoError(t, v.Import(cluster))
			for range 2 {
				staff, err := v.CreateChild(root, issuer.CARequest{
					Name: "Staff", Algorithm: "ed25519", Password: "staff",
					Profile: pki.CAProfile{NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)},
				})
				require.NoError(t, err)
				selected = staff
			}
			return nil
		})
		require.NoError(t, err)
		s := newSigning(c, v)
		s.home()
		test.Tap(button(t, c.page.content, c.T("ca.enroll")))
		choice := controls[*widget.Select](c.page.content)[1]
		require.Equal(t, -1, choice.SelectedIndex())
		choice.SetSelected(s.caLabel(selected, true))
		request, err := profile.NewRequest("Alice", "ed25519", "")
		require.NoError(t, err)
		issueExternalCSR(t, c, request, "staff", "grant")
		saved, err := store.Load()
		require.NoError(t, err)
		require.Len(t, saved.History, 1)
		record := saved.History[0]
		require.Equal(t, selected.ID(), record.IdentityID)
		require.NoError(t, record.Node.CheckSignatureFrom(selected.Chain[0]))
		require.NoError(t, record.Grant.CheckSignatureFrom(cluster.Chain[0]))
		test.Tap(button(t, c.page.content, c.T("ca.reissue")))
		submitPage(t, c)
		fields := controls[*formEntry](c.page.content)
		fields[0].SetText("staff")
		fields[1].SetText("grant")
		submitPage(t, c)
		saved, err = store.Load()
		require.NoError(t, err)
		require.Len(t, saved.History, 2)
		require.Equal(t, selected.ID(), saved.History[1].IdentityID)

		v, err = store.Update(func(v *issuer.Vault) error {
			selected.Key = nil
			v.CAs[selected.ID()] = selected
			return nil
		})
		require.NoError(t, err)
		s = newSigning(c, v)
		latest := saved.History[1]
		s.showRecord(latest, false)
		test.Tap(button(t, c.page.content, c.T("ca.reissue")))
		form := c.page
		test.Tap(form.submit)
		require.Same(t, form, c.page)
		require.Equal(t, c.T("ca.chooseIdentity"), form.message.Text)
		c.popPages(nil)
		s.home()
		test.Tap(button(t, c.page.content, c.T("ca.enroll")))
		request, err = profile.NewRequest("Bob", "ed25519", "")
		require.NoError(t, err)
		issueExternalCSR(t, c, request, "staff", "grant")
		require.Len(t, s.History, 3)
		require.Equal(t, issuer.Identity, s.CAs[s.History[2].IdentityID].Role)
		require.NotEqual(t, selected.ID(), s.History[2].IdentityID)
	})
}

func TestSeparateCertificateDelivery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		request, err := profile.NewRequest("Alice", "ed25519", "protected")
		require.NoError(t, err)
		root, grant, err := demo.NewIssuers()
		require.NoError(t, err)
		identity := signingAuthority(t, root, "identity")
		cluster := signingAuthority(t, grant, "grant")
		csr, err := pki.ParseCSR(request.CSR)
		require.NoError(t, err)

		// Each operator sees only their own signing key and the same public request.
		issue := func(a issuer.Authority, operation, password string) (issuer.Record, [][]byte) {
			t.Helper()
			op := editingClient(t)
			op.store.Dir = t.TempDir()
			v, err := (issuer.Store{Dir: op.store.Dir}).Update(func(v *issuer.Vault) error { return v.Import(a) })
			require.NoError(t, err)
			s := newSigning(op, v)
			s.authority(a)
			if a.Role == issuer.Root {
				controls[*widget.Accordion](op.page.content)[0].Open(0)
			}
			test.Tap(button(t, op.page.content, op.T(operation)))
			issueExternalCSR(t, op, request, password)
			require.Len(t, s.History, 1)
			var delivered [][]byte
			for _, b := range controls[*widget.Button](op.page.content) {
				if b.Text == op.T("action.copy") {
					op.app.Clipboard().SetContent("")
					test.Tap(b)
					synctest.Wait()
					delivered = append(delivered, []byte(op.app.Clipboard().Content()))
				}
			}
			require.Len(t, delivered, 2)
			return s.History[0], delivered
		}
		node, identityFiles := issue(identity, "ca.nodeOnly", "identity")
		authorization, grantFiles := issue(cluster, "ca.grantOnly", "grant")
		nodePEM, rootPEM := identityFiles[0], identityFiles[1]
		grantPEM := grantFiles[0]
		c := editingClient(t)
		c.store.Dir = t.TempDir()
		require.NoError(t, c.store.Save(&request))
		c.records = []profile.Record{request}
		c.selectNetwork(request.ID)
		other, _, err := demo.NewIssuers()
		require.NoError(t, err)
		overlay := c.window.Canvas().Overlays()
		paste := func(label string, data []byte) {
			t.Helper()
			c.app.Clipboard().SetContent(string(data))
			tapRow(t, c.page.content, c.T(label))
			test.Tap(button(t, overlay.Top(), c.T("import.paste")))
			synctest.Wait()
		}
		test.Tap(button(t, c.window.Content(), c.T("request.import")))
		test.Tap(button(t, overlay.Top(), c.T("import.separate")))
		form := c.page
		paste("ca.grantCert", pki.EncodeCertificatesPEM([]*x509.Certificate{authorization.Grant}))
		dismissInputError(t, c, "import.failed", c.T("ca.incompleteGrant"))
		paste("ca.grantCert", grantPEM)
		paste("ca.nodeCert", grantPEM)
		dismissInputError(t, c, "import.failed", c.T("import.expected", c.T("ca.nodeCert")))
		paste("ca.nodeCert", nodePEM)
		require.True(t, form.submit.Disabled())
		paste("identity.root", pki.EncodeCertificatesPEM(cluster.Chain))
		dismissInputError(t, c, "import.failed", c.T("ca.invalidRoot"))
		paste("identity.root", pki.EncodeCertificatesPEM(other.Chain))
		test.Tap(form.submit)
		synctest.Wait()
		require.Same(t, form, c.page)
		test.Tap(button(t, overlay.Top(), c.T("action.close")))
		paste("identity.root", rootPEM)
		paste("node.yml", grantFiles[1])
		submitPage(t, c)
		require.NotSame(t, form, c.page)
		test.Tap(c.page.cancel)
		require.Same(t, form, c.page)
		saved, err := c.store.Load(t.Context())
		require.NoError(t, err)
		require.Equal(t, request.CSR, saved[0].CSR)
		paste("node.yml", []byte("interface:\n  mode: [vpn]"))
		dismissInputError(t, c, "import.failed", "node.yml: "+c.T("error.yamlLine", "2"))
		paste("node.yml", []byte("interface: {mode: vpn, name: test0}"))
		test.Tap(button(t, overlay.Top(), c.T("action.close")))
		paste("node.yml", []byte("interface: {mode: netstack}\ntransport: {listen: {automatic: true}}"))
		submitPage(t, c)
		submitPage(t, c)
		saved, err = c.store.Load(t.Context())
		require.NoError(t, err)
		require.Len(t, saved, 1)
		network := saved[0]
		require.Equal(t, request.ID, network.ID)
		require.Equal(t, request.Profile.Key, network.Profile.Key)
		require.Equal(t, authorization.Member, network.Info.Member)
		require.Equal(t, service.ModeForward, network.Info.Mode)
		require.Empty(t, network.CSR)

		next, err := root.IssueNode(csr, node.Member.ID, node.Issued, node.Expires.Add(-time.Minute))
		require.NoError(t, err)
		network.Profile.Node = bytes.ReplaceAll(network.Profile.Node, []byte("\n"), []byte("\r\n"))
		replace := func(rec profile.Record, label string, chain []*x509.Certificate) profile.Record {
			t.Helper()
			c.importConfig(&rec, false)
			test.Tap(button(t, overlay.Top(), c.T("import.separate")))
			paste(label, pki.EncodeCertificatesPEM(chain))
			submitPage(t, c)
			submitPage(t, c)
			saved, err := c.store.Load(t.Context())
			require.NoError(t, err)
			require.Equal(t, rec.Profile.Config, saved[0].Profile.Config)
			return saved[0]
		}
		c.importCertificates(network)
		paste("ca.nodeCert", nodePEM)
		require.True(t, c.page.submit.Disabled())
		test.Tap(c.page.cancel)
		updated := replace(network, "ca.nodeCert", pki.IssuedChain(next, root.Chain))
		require.Equal(t, next.NotAfter, updated.Info.NodeExpires)
		require.Equal(t, grantPEM, updated.Profile.Grant)

		member := authorization.Member
		member.Groups = []string{"Ops"}
		newGrant, err := grant.IssueGrant(csr, pki.GrantProfile{
			Name: authorization.Name, IPv4: member.IPv4, IPv6: member.IPv6, Scope: member.Scope,
			PublicKeyHash: member.ID, NotBefore: authorization.Issued, NotAfter: authorization.Expires,
		})
		require.NoError(t, err)
		final := replace(updated, "ca.grantCert", pki.IssuedChain(newGrant, grant.Chain))
		require.Equal(t, member, final.Info.Member)
		require.Equal(t, updated.Profile.Node, final.Profile.Node)
		_, err = final.Unlock(t.Context(), "protected")
		require.NoError(t, err)
	})
}
