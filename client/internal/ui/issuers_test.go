package ui

import (
	"bytes"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/sha256"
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
	"gopkg.d7z.net/waysplice/client/internal/workspace"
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
		c.openSigning()
		synctest.Wait()
		pasteInput(t, c, "ca.import", pki.EncodeCertificatesPEM([]*x509.Certificate{root}))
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

		tapRow(t, c.page.content, c.T("ca.signSettings"))
		form := c.page
		controls[*formEntry](form.content)[0].SetText("https://example.org/draft")
		store := issuer.Store{Dir: c.store.Dir}
		_, err = store.Update(func(v *issuer.Vault) error {
			other := v.CAs[a.ID()]
			other.CRL = []string{"https://example.org/updated"}
			v.CAs[a.ID()] = other
			return nil
		})
		require.NoError(t, err)
		test.Tap(form.submit)
		synctest.Wait()
		require.Same(t, form, c.page)
		require.Equal(t, c.T("workspace.changed"), form.message.Text)
		require.True(t, form.dirty())
		saved, err := store.Load()
		require.NoError(t, err)
		require.Equal(t, []string{"https://example.org/updated"}, saved.CAs[a.ID()].CRL)
	})
}

func pasteInput(t *testing.T, c *client, action string, data []byte) {
	t.Helper()
	c.app.Clipboard().SetContent(string(data))
	if action == "ca.inspect" {
		tapRow(t, c.page.content, c.T("ca.tools"))
		tapMenuItem(t, controls[*widget.PopUpMenu](c.window.Canvas().Overlays().Top())[0], c.T(action))
	} else {
		test.Tap(button(t, c.page.content, c.T(action)))
	}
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
	signWithPasswords(t, c, passwords...)
}

func signWithPasswords(t *testing.T, c *client, passwords ...string) {
	t.Helper()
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
		home := c.page
		test.Tap(button(t, c.page.content, c.T("ca.child", c.T("ca.cluster"))))
		fields := controls[*formEntry](c.page.content)
		fields[0].SetText("HQ")
		fields[1].SetText("password")
		fields[2].SetText("Office")
		submitPage(t, c)
		tap("template.title")
		tapRow(t, c.page.content, "default")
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
		c.popPages(home)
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
		signWithPasswords(t, c, "password")
		tap("ca.importLocal")
		synctest.Wait()
		test.Tap(c.page.cancel)
		tap("ca.later")
		require.Same(t, home, c.page)
		tapRow(t, c.page.content, pending.Name)
		tap("ca.deliver")
		tap("ca.importLocal")
		synctest.Wait()
		test.Tap(c.page.cancel)
		c.popPages(nil)
		test.Tap(button(t, c.window.Content(), c.T("ca.localResults")))
		synctest.Wait()
		tapRow(t, c.page.content, "Office")
		synctest.Wait()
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
				accordions := controls[*widget.Accordion](c.page.content)
				accordions[len(accordions)-1].Open(0)
				for _, input := range controls[*formEntry](c.page.content) {
					if input.PlaceHolder == c.T("identity.groups") {
						input.SetText("Ops")
					}
				}
			}
			submitPage(t, c)
		}
		home := c.page
		test.Tap(button(t, c.page.content, c.T("ca.manage")))
		create(issuer.Root, "HQ")
		create(issuer.Identity, "Staff")
		c.popPages(c.page.parent)
		create(issuer.Cluster, "Office")
		test.Tap(button(t, c.page.content, c.T("ca.clusterSettings")))
		create(issuer.Site, "Branch")
		c.popPages(home)
		test.Tap(button(t, c.page.content, c.T("ca.manage")))
		tapRow(t, c.page.content, "HQ")
		tapRow(t, c.page.content, c.T("ca.key"))
		test.Tap(button(t, c.page.content, c.T("ca.removeKey")))
		overlays := c.window.Canvas().Overlays()
		test.Tap(button(t, overlays.Top(), c.T("ca.removeKey")))
		synctest.Wait()
		c.popPages(home)
		test.Tap(button(t, c.page.content, c.T("ca.clusters")))
		test.Tap(button(t, c.page.content, c.T("ca.enroll")))
		req, err := profile.NewRequest("External", "ml-dsa-44", "")
		require.NoError(t, err)
		pasteInput(t, c, "ca.csr", req.CSR)
		pickers := controls[*widget.Select](c.page.content)
		require.Contains(t, pickers[0].Selected, "Staff")
		require.Contains(t, pickers[1].Selected, "Office")
		for _, field := range controls[*formEntry](c.page.content) {
			if field.PlaceHolder == c.T("identity.groups") {
				field.SetText("Ops, QA")
			}
		}
		pickers[1].SetSelectedIndex(1)
		require.Contains(t, pickers[1].Selected, "Branch")
		controls[*formEntry](c.page.content)[0].SetText("Alice")
		groups := controls[*widget.CheckGroup](c.page.content)[0]
		require.Equal(t, []string{"Ops"}, groups.Selected)
		submitPage(t, c)
		test.Tap(controls[*widget.Check](c.page.content)[0])
		signWithPasswords(t, c, "secret")
		v, err := store.Load()
		require.NoError(t, err)
		require.Len(t, v.History, 1)
		record := v.History[0]
		require.Equal(t, "Branch", v.CAs[record.GrantID].Name)
		require.Equal(t, "Staff", v.CAs[record.IdentityID].Name)
		require.Equal(t, "Office", v.CAs[record.ClusterID].Name)
		require.Empty(t, v.CAs[v.CAs[record.ClusterID].RootID()].Key)
		require.True(t, netip.MustParsePrefix("10.13.0.0/26").Contains(record.Member.IPv4))
		require.Equal(t, []string{"Ops"}, record.Member.Groups)
		c.popPages(home)
		controls[*formEntry](home.content)[0].SetText("Alice")
		tapRow(t, c.page.content, "Alice")
		test.Tap(button(t, c.page.content, c.T("ca.reissue")))
		test.Tap(button(t, c.page.content, c.T("ca.override")))
		tapRow(t, c.page.content, c.T("relay.title"))
		controls[*widget.Check](c.page.content)[0].SetChecked(true)
		submitPage(t, c)
		submitPage(t, c)
		groups = controls[*widget.CheckGroup](c.page.content)[0]
		test.Tap(controls[*widget.Check](groups)[0])
		submitPage(t, c)
		signWithPasswords(t, c, "secret")
		v, err = store.Load()
		require.NoError(t, err)
		require.Len(t, v.History, 2)
		require.Equal(t, record.ID(), v.History[1].Previous)
		require.Equal(t, record.GrantID, v.History[1].GrantID)
		require.Equal(t, record.Member.Addresses, v.History[1].Member.Addresses)
		require.Empty(t, v.History[1].Member.Groups)
		current, archived := v.Issuances()
		require.Len(t, current, 1)
		require.Equal(t, v.History[1].ID(), current[0].ID())
		require.Len(t, archived, 1)
		require.Equal(t, record.ID(), archived[0].ID())
		c.popPages(home)
		require.Equal(t, "Alice", controls[*formEntry](home.content)[0].Text)
		session := newSigning(c, v)
		c.records = []profile.Record{req}
		reissued := v.History[1].Inspection(v).Profile()
		require.NotNil(t, session.localRecipient(v.History[1], reissued, ""))
		require.Nil(t, session.localRecipient(record, record.Inspection(v).Profile(), ""))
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
		require.Nil(t, session.localRecipient(v.History[1], reissued, ""))
		c.records[0], err = profile.ImportProfile(t.Context(), service.Profile{Node: original.Profile.Node, Grant: reissued.Grant}, &original)
		require.NoError(t, err)
		require.Same(t, &c.records[0], session.localRecipient(v.History[1], reissued, ""))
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

func TestClusterSelectionUsesMatchingSignersAndTemplate(t *testing.T) {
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
				if i == 1 {
					require.NoError(t, a.SetTemplate("default", []byte("interface: {mode: netstack}\ntransport: {listen: {automatic: true}}")))
				}
				require.NoError(t, v.Import(a))
				grants = append(grants, a)
				if i == 2 {
					continue
				}
				parent := signingAuthority(t, root, "root")
				require.NoError(t, v.Import(parent))
				roots = append(roots, parent)
			}
			return nil
		})
		require.NoError(t, err)
		s := newSigning(c, v)
		s.home()
		selectCluster := func(a issuer.Authority) {
			if c.signingView.cluster != "" {
				tapRow(t, c.page.content, s.caLabel(s.CAs[c.signingView.cluster], false))
			}
			tapRow(t, c.page.content, s.caLabel(a, false))
		}
		selectCluster(grants[0])
		require.Equal(t, grants[0].ID(), c.signingView.cluster)
		selectCluster(grants[2])
		test.Tap(button(t, c.page.content, c.T("ca.grantOnly")))
		c.popPages(s.root)
		selectCluster(grants[1])
		test.Tap(button(t, c.page.content, c.T("ca.enroll")))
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
		request, err := profile.NewRequest("Alice", "ed25519", "")
		require.NoError(t, err)
		pasteInput(t, c, "ca.csr", request.CSR)
		choice := controls[*widget.Select](c.page.content)[0]
		require.Equal(t, -1, choice.SelectedIndex())
		choice.SetSelected(s.caLabel(selected, true))
		for _, option := range controls[*widget.Check](c.page.content) {
			if option.Text == c.T("topology.allow") {
				test.Tap(option)
			}
		}
		controls[*formEntry](c.page.content)[0].SetText(request.Name)
		submitPage(t, c)
		test.Tap(controls[*widget.Check](c.page.content)[0])
		signWithPasswords(t, c, "staff", "grant")
		saved, err := store.Load()
		require.NoError(t, err)
		require.Len(t, saved.History, 1)
		record := saved.History[0]
		require.Equal(t, selected.ID(), record.IdentityID)
		require.True(t, record.Member.TopologyRead)
		require.NoError(t, record.Node.CheckSignatureFrom(selected.Chain[0]))
		require.NoError(t, record.Grant.CheckSignatureFrom(cluster.Chain[0]))
		c.popPages(s.root)
		tapRow(t, c.page.content, "Alice")
		test.Tap(button(t, c.page.content, c.T("ca.reissue")))
		submitPage(t, c)
		signWithPasswords(t, c, "staff", "grant")
		saved, err = store.Load()
		require.NoError(t, err)
		require.Len(t, saved.History, 2)
		require.Equal(t, selected.ID(), saved.History[1].IdentityID)
		require.True(t, saved.History[1].Member.TopologyRead)

		v, err = store.Update(func(v *issuer.Vault) error {
			selected.Key = nil
			v.CAs[selected.ID()] = selected
			return nil
		})
		require.NoError(t, err)
		s = newSigning(c, v)
		latest := saved.History[1]
		s.openRecord(latest)
		test.Tap(button(t, c.page.content, c.T("ca.reissue")))
		form := c.page
		test.Tap(form.submit)
		require.Same(t, form, c.page)
		require.Equal(t, c.T("ca.chooseIdentity"), form.message.Text)
		controls[*widget.Select](form.content)[0].SetSelectedIndex(0)
		submitPage(t, c)
		signWithPasswords(t, c, "staff", "grant")
		require.Len(t, s.current, 1)
		require.NotEqual(t, selected.ID(), s.current[0].IdentityID)
		require.Equal(t, latest.ID(), s.current[0].Previous)
		s.identityHistory(selected)
		controls[*widget.Accordion](c.page.content)[0].Open(0)
		tapRow(t, c.page.content, "Alice")
		test.Tap(button(t, c.page.content, c.T("ca.deliver")))
		test.Tap(button(t, c.page.content, c.T("action.copy")))
		synctest.Wait()
		old := latest.Inspection(s.Vault).Profile()
		data, err := (service.Profile{Node: old.Node, Grant: old.Grant}).ExportSigned()
		require.NoError(t, err)
		require.Equal(t, string(data), c.app.Clipboard().Content())
		c.popPages(nil)
		s.home()
		test.Tap(button(t, c.page.content, c.T("ca.enroll")))
		request, err = profile.NewRequest("Bob", "ed25519", "")
		require.NoError(t, err)
		issueExternalCSR(t, c, request, "staff", "grant")
		require.Len(t, s.History, 4)
		require.Equal(t, issuer.Identity, s.CAs[s.History[3].IdentityID].Role)
		require.Equal(t, s.History[2].IdentityID, s.History[3].IdentityID)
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

func TestChaosMemberAllocationDuringReview(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := editingClient(t)
		c.store.Dir = t.TempDir()
		store := issuer.Store{Dir: c.store.Dir}
		root, cluster, err := demo.NewIssuers()
		require.NoError(t, err)
		parent := signingAuthority(t, root, "key")
		grant := signingAuthority(t, cluster, "key")
		v, err := store.Update(func(v *issuer.Vault) error {
			if err := v.Import(parent); err != nil {
				return err
			}
			return v.Import(grant)
		})
		require.NoError(t, err)
		s := newSigning(c, v)
		s.home()
		request, err := profile.NewRequest("Alice", "ed25519", "")
		require.NoError(t, err)
		test.Tap(button(t, c.page.content, c.T("ca.enroll")))
		pasteInput(t, c, "ca.csr", request.CSR)
		form := c.page
		inputs := controls[*formEntry](form.content)
		inputs[0].SetText(request.Name)
		submitPage(t, c)
		review := c.page
		allocated := v.Suggest(grant)
		v, err = store.Update(func(v *issuer.Vault) error { return v.Reserve(grant.ID(), "Gateway", allocated) })
		require.NoError(t, err)
		test.Tap(controls[*widget.Check](review.content)[0])
		password := controls[*formEntry](review.content)[0]
		password.SetText("key")
		test.Tap(review.submit)
		synctest.Wait()
		require.Same(t, review, c.page)
		require.Contains(t, review.message.Text, "Gateway")
		require.Empty(t, password.Text)
		test.Tap(review.cancel)
		require.Same(t, form, c.page)
		require.Equal(t, request.Name, inputs[0].Text)
		available := v.Suggest(grant)
		inputs[1].SetText(available.IPv4.String())
		inputs[2].SetText(available.IPv6.String())
		submitPage(t, c)
		test.Tap(controls[*widget.Check](c.page.content)[0])
		signWithPasswords(t, c, "key")
		saved, err := store.Load()
		require.NoError(t, err)
		current, _ := saved.Issuances()
		require.Len(t, current, 1)
		require.Equal(t, available, current[0].Member.Addresses)
		require.Equal(t, request.RequestFingerprint(), current[0].Member.ID.String())
		c.popPages(s.root)
		test.Tap(button(t, c.page.content, c.T("ca.ledger")))
		tapRow(t, c.page.content, "Gateway")
		require.Contains(t, labelText(c.page.content), allocated.IPv4.String())
	})
}

func TestIndependentCASettingsAndExternalDelegation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := editingClient(t)
		c.store.Dir = t.TempDir()
		s := newSigning(c, &issuer.Vault{})
		s.home()
		s.newCluster()
		fields := controls[*formEntry](c.page.content)
		fields[0].SetText("HQ")
		fields[1].SetText("root secret")
		fields[2].SetText("Lab")
		fields[3].SetText("cluster secret")
		fields[4].SetText("lab1")
		fields[2].SetText("Lab network")
		caOptions := controls[*widget.Accordion](c.page.content)
		for i, url := range []string{"https://example.org/root", "https://example.org/cluster"} {
			options := caOptions[i]
			options.Open(0)
			nested := controls[*widget.Accordion](options.Items[0].Detail)[0]
			nested.Open(0)
			controls[*formEntry](nested.Items[0].Detail)[0].SetText(url)
		}
		submitPage(t, c)
		a := s.CAs[c.signingView.cluster]
		require.Equal(t, "lab1", a.Plan().Network())
		require.Equal(t, []string{"https://example.org/cluster"}, a.CRL)
		require.Equal(t, []string{"https://example.org/root"}, a.Chain[0].CRLDistributionPoints)
		_, err := a.Unlock("cluster secret")
		require.NoError(t, err)
		test.Tap(button(t, c.page.content, c.T("ca.manage")))
		tapRow(t, c.page.content, "HQ")
		authority := c.page
		tapRow(t, c.page.content, c.T("ca.key"))
		test.Tap(button(t, c.page.content, c.T("ca.passwordChange")))
		fields = controls[*formEntry](c.page.content)
		fields[0].SetText("root secret")
		fields[1].SetText("rotated")
		submitPage(t, c)
		c.popPages(authority)
		tapRow(t, c.page.content, c.T("ca.signSettings"))
		controls[*formEntry](c.page.content)[0].SetText("https://example.org/updated")
		submitPage(t, c)
		test.Tap(button(t, c.page.content, c.T("ca.child", c.T("ca.identity"))))
		fields = controls[*formEntry](c.page.content)
		fields[0].SetText("rotated")
		fields[1].SetText("Staff")
		controls[*widget.Accordion](c.page.content)[0].Open(0)
		external, err := profile.NewRequest("Staff", "ed25519", "")
		require.NoError(t, err)
		pasteInput(t, c, "ca.external", external.CSR)
		test.Tap(c.page.submit)
		require.Len(t, s.CAs, 2)
		test.Tap(controls[*widget.Check](c.page.content)[0])
		submitPage(t, c)
		saved, err := (issuer.Store{Dir: c.store.Dir}).Load()
		require.NoError(t, err)
		require.Len(t, saved.CAs, 3)
		staff := saved.CAs[c.page.caID]
		require.Equal(t, issuer.Identity, staff.Role)
		require.Empty(t, staff.Key)
		require.Equal(t, []string{"https://example.org/updated"}, staff.Chain[0].CRLDistributionPoints)
		require.Equal(t, []string{"https://example.org/cluster"}, saved.CAs[a.ID()].CRL)
	})
}

func TestReissueAdjustsOnlyMemberDeployment(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := editingClient(t)
		c.store.Dir = t.TempDir()
		store := issuer.Store{Dir: c.store.Dir}
		root, cluster, err := demo.NewIssuers()
		require.NoError(t, err)
		identity := signingAuthority(t, root, "secret")
		grant := signingAuthority(t, cluster, "secret")
		local, err := profile.NewRequest("Gateway", "ed25519", "")
		require.NoError(t, err)
		csr, err := pki.ParseCSR(local.CSR)
		require.NoError(t, err)
		config := []byte(`transport: {listen: {automatic: true}}
anycast_ips: [10.13.0.200]
forwards:
  - {direction: in, protocol: tcp, listen: "10.13.0.200:80", target: "127.0.0.1:8080"}
  - {direction: in, protocol: tcp, listen: ":443", target: "127.0.0.1:8443"}
`)
		v, err := store.Update(func(v *issuer.Vault) error {
			require.NoError(t, v.Import(identity))
			require.NoError(t, v.Import(grant))
			req := issuer.Request{Approved: sha256.Sum256(csr.RawSubjectPublicKeyInfo), Record: issuer.Record{
				Name: local.Name, CSR: local.CSR, Config: config, Expires: time.Now().Add(time.Hour),
				ClusterID: grant.ID(), GrantID: grant.ID(), IdentityID: identity.ID(),
			}}
			req.Member.Addresses = v.Suggest(grant)
			req.Member.AnycastIPs = []netip.Addr{netip.MustParseAddr("10.13.0.200")}
			_, err := v.Issue(req, "secret", "secret")
			return err
		})
		require.NoError(t, err)
		s := newSigning(c, v)
		s.openRecord(v.History[0])
		test.Tap(button(t, c.page.content, c.T("ca.reissue")))
		form := c.page
		controls[*widget.Accordion](form.content)[0].Open(0)
		for _, field := range controls[*formEntry](form.content) {
			if field.Text == "10.13.0.200" {
				field.SetText("")
			}
		}
		name := controls[*formEntry](form.content)[0]
		name.SetText("")
		test.Tap(form.submit)
		require.Same(t, form, c.page)
		require.Equal(t, c.T("error.name"), form.message.Text)
		name.SetText(local.Name)
		test.Tap(form.submit)
		adjust := button(t, c.page.content, c.T("ca.adjust"))
		test.Tap(adjust)
		confirm := c.window.Canvas().Overlays().Top().(*modal)
		require.Contains(t, labelText(confirm.scroll.Content), "10.13.0.200:80")
		test.Tap(confirm.cancel)
		require.True(t, c.page.submit.Disabled())
		test.Tap(adjust)
		test.Tap(c.window.Canvas().Overlays().Top().(*modal).submit)
		submitPage(t, c)
		require.Same(t, form, c.page)
		submitPage(t, c)
		require.Len(t, s.History, 1)
		signWithPasswords(t, c, "secret")
		saved, err := store.Load()
		require.NoError(t, err)
		require.Equal(t, config, saved.History[0].Config)
		require.Equal(t, v.CAs[grant.ID()].DefaultConfig(), saved.CAs[grant.ID()].DefaultConfig())
		current := saved.Latest(v.History[0])
		require.Empty(t, current.Member.AnycastIPs)
		info, err := service.InspectTemplate(&service.Profile{Config: current.Config}, grant.Plan(), current.Member)
		require.NoError(t, err)
		require.Empty(t, info.AnycastIPs)
		require.Len(t, info.Forwards, 1)
		require.Equal(t, "127.0.0.1:8443", info.Forwards[0].Target)
	})
}

func TestSigningDeskTemplateAndDelivery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := editingClient(t)
		c.records = nil
		c.store.Dir = t.TempDir()
		c.showHome()
		c.applicationSettings()
		tapRow(t, c.page.content, c.T("mode.signing"))
		synctest.Wait()
		require.True(t, c.signingOnly)
		home := c.page
		tap := func(key string) { test.Tap(button(t, c.page.content, c.T(key))); synctest.Wait() }
		test.Tap(button(t, home.content, c.T("ca.child", c.T("ca.cluster"))))
		fields := controls[*formEntry](c.page.content)
		fields[0].SetText("Office")
		fields[1].SetText("secret")
		fields[2].SetText("Office")
		submitPage(t, c)
		tap("template.title")
		pasteInput(t, c, "ca.importYAML", []byte("relay: ["))
		require.True(t, c.page.submit.Disabled())
		controls[*formEntry](c.page.content)[0].SetText("Branch")
		tap("ca.yml")
		controls[*formEntry](c.page.content)[0].SetText("relay: true\n")
		submitPage(t, c)
		submitPage(t, c)
		tapRow(t, c.page.content, c.T("template.actions"))
		tapMenuItem(t, controls[*widget.PopUpMenu](c.window.Canvas().Overlays().Top())[0], c.T("template.makeDefault"))
		synctest.Wait()
		require.True(t, c.page.scroll.Visible())
		c.popPages(home)
		pending, err := profile.NewRequest("Alice", "ed25519", "")
		require.NoError(t, err)
		alias := pending
		alias.Name = "A copy"
		require.NoError(t, c.store.Save(&alias))
		require.NoError(t, c.store.Save(&pending))
		tap("ca.enroll")
		tapRow(t, c.page.content, pending.Name)
		tap("ca.override")
		tap("ca.yml")
		controls[*formEntry](c.page.content)[0].SetText("relay: true\ninterface: {mode: netstack}\n")
		submitPage(t, c)
		submitPage(t, c)
		for _, pick := range controls[*widget.Select](c.page.content) {
			if slices.Contains(pick.Options, "Branch.yml") {
				pick.SetSelected("default.yml")
				pick.SetSelected("Branch.yml")
			}
		}
		submitPage(t, c)
		tap("cli.title")
		guide := labelText(c.page.content)
		require.Contains(t, guide, "networks/"+pending.ID+"/pki/node.csr")
		require.Contains(t, guide, "authorities/Office-2/ca.key")
		require.Contains(t, guide, "--approved-key "+pending.RequestFingerprint())
		c.popPages(c.page.parent)
		signWithPasswords(t, c, "secret")
		tap("ca.exportLocal")
		test.Tap(button(t, c.window.Canvas().Overlays().Top(), c.T("action.cancel")))
		require.Nil(t, c.cancel)
		c.popPages(home)
		tapRow(t, c.page.content, pending.Name)
		tap("template.update")
		test.Tap(button(t, c.page.content, "default"))
		submitPage(t, c)
		tap("action.copy")
		require.Contains(t, c.app.Clipboard().Content(), "vpn")
		saved, err := (issuer.Store{Dir: c.store.Dir}).Load()
		require.NoError(t, err)
		require.Len(t, saved.History, 1)
		history := saved.History[0]
		require.Contains(t, string(history.Config), "netstack")
		require.Equal(t, "relay: true\n", string(saved.CAs[history.ClusterID].DefaultConfig()))
		archive, err := backup.Export(t.Context(), c.store.Dir)
		require.NoError(t, err)
		dst := issuer.Store{Dir: t.TempDir()}
		_, err = backup.Import(t.Context(), dst.Dir, archive)
		require.NoError(t, err)
		imported, err := dst.Load()
		require.NoError(t, err)
		require.True(t, saved.CAs[history.ClusterID].SameSettings(imported.CAs[history.ClusterID]))
		requests, err := c.store.LoadRequests(t.Context())
		require.NoError(t, err)
		require.ElementsMatch(t, []profile.Record{alias, pending}, requests)
	})
}

func TestNetworkTemplateRoundTrip(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := editingClient(t)
		c.store.Dir = t.TempDir()
		root, ca, err := demo.NewIssuers()
		require.NoError(t, err)
		opts, err := demo.NodeOptionsWithIssuers(root, ca, demo.NewHost(2))
		require.NoError(t, err)
		store := issuer.Store{Dir: c.store.Dir}
		v, err := store.Update(func(v *issuer.Vault) error { return v.Import(issuer.Authority{Chain: ca.Chain}) })
		require.NoError(t, err)
		rec, err := profile.ImportProfile(t.Context(), editorDeployment(t, opts[0].Auth, "interface: {mode: netstack}"), nil)
		require.NoError(t, err)
		rec.Group, rec.Profile.Overrides.Relay = "Office", new(true)
		require.NoError(t, c.store.Save(&rec))
		c.records = []profile.Record{rec}
		c.selectNetwork(rec.ID)
		c.nodeConfig(rec)
		test.Tap(button(t, c.page.content, c.T("template.title")))
		synctest.Wait()
		test.Tap(button(t, c.page.content, c.T("template.saveAs", v.CAs[rec.Info.Cluster].Name)))
		controls[*formEntry](c.page.content)[0].SetText("Branch")
		submitPage(t, c)
		v, err = store.Load()
		require.NoError(t, err)
		want, err := rec.Deployment().ExportTemplate(nil)
		require.NoError(t, err)
		require.Equal(t, want, v.CAs[rec.Info.Cluster].Templates["Branch"])
		test.Tap(button(t, c.page.content, "default"))
		synctest.Wait()
		submitPage(t, c)
		saved, err := c.store.Load(t.Context())
		require.NoError(t, err)
		require.Len(t, saved, 1)
		require.Equal(t, service.ModeVPN, saved[0].Info.Mode)
		require.True(t, saved[0].Settings().Relay)
		require.Equal(t, rec.Group, saved[0].Group)
		require.Equal(t, rec.Profile.Key, saved[0].Profile.Key)
	})
}

func TestOfflineCARequestImport(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := editingClient(t)
		c.store.Dir = t.TempDir()
		c.signingView.manage = true
		c.openSigning()
		synctest.Wait()
		home := c.page
		test.Tap(button(t, c.page.content, c.T("ca.request")))
		fields := controls[*formEntry](c.page.content)
		fields[0].SetText("Branch")
		fields[1].SetText("request password")
		fields[2].SetText("request password")
		submitPage(t, c)
		test.Tap(button(t, c.page.content, c.T("request.copy")))
		csr, err := pki.ParseCSR([]byte(c.app.Clipboard().Content()))
		require.NoError(t, err)
		root, _, err := demo.NewIssuers()
		require.NoError(t, err)
		now := time.Now()
		leaf, err := root.IssueCA(csr, pki.CAProfile{Subject: pkix.Name{CommonName: "Identity"}, NotBefore: now, NotAfter: now.Add(time.Hour)}, sha256.Sum256(csr.RawSubjectPublicKeyInfo))
		require.NoError(t, err)
		pasteInput(t, c, "request.import", pki.EncodeCertificatesPEM(root.Chain))
		dismissInputError(t, c, "import.failed", c.T("error.keyMismatch"))
		c.popPages(home)
		pasteInput(t, c, "ca.import", pki.EncodeCertificatesPEM(pki.IssuedChain(leaf, root.Chain)))
		signWithPasswords(t, c, "request password")
		v, err := (issuer.Store{Dir: c.store.Dir}).Load()
		require.NoError(t, err)
		require.Empty(t, v.Pending)
		ca := v.CAs[issuer.Fingerprint(leaf)]
		require.Equal(t, issuer.Identity, ca.Role)
		_, err = ca.Unlock("request password")
		require.NoError(t, err)
	})
}

func TestNetworkCLIGuide(t *testing.T) {
	const name = "Office's [North] $team"
	require.Equal(t, "'Office'\\''s [North] $team'", shellQuote(name, false))
	require.Equal(t, "'Office''s [North] $team'", shellQuote(name, true))
	require.Equal(t, "'Office’’s'", shellQuote("Office’s", true))

	synctest.Test(t, func(t *testing.T) {
		c := editingClient(t)
		c.store.Dir = t.TempDir()
		_, ca, err := demo.NewIssuers()
		require.NoError(t, err)
		const pin = "authorities/" + name + "/ca.pem"
		require.NoError(t, workspace.Restore(c.store.Dir, workspace.Files{
			pin:                        pki.EncodeCertificatesPEM(ca.Chain),
			"authorities/Other/ca.pem": []byte("damaged"),
		}))
		rec := c.records[0]
		rec.Info.Cluster = issuer.Fingerprint(ca.Chain[0])
		c.networkCLI(rec)
		synctest.Wait()
		guide := labelText(c.page.content)
		require.Contains(t, guide, "--cluster-ca "+cliArg(pin))
		require.Contains(t, guide, "waysplice run --check -c "+cliArg("networks/"+rec.ID+"/node.yml"))
	})
}
