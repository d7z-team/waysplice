package ui

import (
	"bytes"
	"strings"
	"time"

	"gopkg.d7z.net/waysplice/client/internal/i18n"
	"gopkg.d7z.net/waysplice/client/internal/issuer"
	"gopkg.d7z.net/waysplice/client/internal/workspace"

	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
)

func (s *signing) requestCA() {
	name := newFormEntry()
	algorithm := s.algorithmField("ml-dsa-87")
	password, repeat := secretField(s.T("ca.newPass")), secretField(s.T("key.repeat"))
	e := s.edit(s.T("ca.request"), container.NewVBox(bodyText(s.T("ca.name")), name, bodyText(s.T("request.algorithm")), algorithm, password, repeat))
	e.watch(name, algorithm, password, repeat)
	s.validateDisplayName(name, e.submit, "")
	e.submit.OnTapped = func() {
		if password.Text != repeat.Text {
			e.fail(s.T("key.mismatch"))
			return
		}
		req := issuer.CARequest{Name: strings.TrimSpace(name.Text), Algorithm: algorithms[algorithm.SelectedIndex()].id, Password: password.Text}
		password.SetText("")
		repeat.SetText("")
		var pending issuer.PendingCA
		s.commit(e.parent, func(v *issuer.Vault) error {
			var err error
			pending, err = v.RequestCA(req)
			return err
		}, func() { s.pendingCA(pending) })
	}
}

func (s *signing) pendingCA(p issuer.PendingCA) {
	name, dir := p.CSR.Subject.CommonName, p.Directory()
	csr := string(p.PEM())
	body := container.NewVBox(wrappedHeading(name), s.publicKeyFingerprint(p.CSR.RawSubjectPublicKeyInfo),
		s.copyAndExport(s.T("request.copy"), s.T("request.export"), workspace.PortableName(name)+".csr", func() string { return csr }))
	if !s.mobile {
		body.Add(s.cliButton(func() {
			s.cliGuide("", inspectCSR("authorities/"+dir+"/ca.csr"))
		}))
	}
	page := s.openPage(s.T("ca.request"), body, false)
	body.Add(action(s.T("request.import"), theme.LoginIcon(), func() { s.chooseAuthority(dir) }))
	remove := action(s.T("action.delete"), theme.DeleteIcon(), func() {
		s.confirm(s.T("ca.cancelRequest", name), s.T("action.delete"), func() {
			s.commit(page.parent, func(v *issuer.Vault) error {
				current, ok := v.Pending[dir]
				if !ok || !bytes.Equal(current.Key, p.Key) {
					return i18n.Problem{Code: "workspace.changed"}
				}
				delete(v.Pending, dir)
				return nil
			}, nil)
		})
	})
	remove.Importance = widget.DangerImportance
	body.Add(remove)
}

func (s *signing) confirmCARequest(p issuer.PendingCA, ca issuer.Authority, keep *page) {
	password := secretField(s.T("ca.password"))
	preview := container.NewVBox(
		wrappedHeading(s.caLabel(ca, true)),
		bodyText(s.caRole(ca.Role)+" · "+ca.Expires().Local().Format(time.DateOnly)),
		bodyText(p.CSR.Subject.CommonName),
		s.publicKeyFingerprint(p.CSR.RawSubjectPublicKeyInfo),
		s.fingerprint(s.T("identity.root"), ca.RootID()),
		s.fingerprint("X.509", ca.ID()),
		action(s.T("ca.certificates"), theme.DocumentIcon(), func() { s.certificateDetails(issuer.Inspection{CA: ca.Chain}) }),
		password,
	)
	e := s.edit(s.T("request.import"), preview)
	e.watch(password)
	e.submit.SetText(s.T("import.confirm"))
	e.submit.OnTapped = func() {
		pass := password.Text
		password.SetText("")
		s.commit(keep, func(v *issuer.Vault) error { return v.CompleteCA(p.Directory(), ca, pass) }, func() { s.authority(s.CAs[ca.ID()]) })
	}
}
