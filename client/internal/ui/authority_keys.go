package ui

import (
	"bytes"
	"cmp"
	"io"
	"maps"
	"slices"
	"strings"
	"time"

	"gopkg.d7z.net/waysplice/client/internal/i18n"
	"gopkg.d7z.net/waysplice/client/internal/issuer"
	"gopkg.d7z.net/waysplice/client/internal/workspace"
	"gopkg.d7z.net/waysplice/internal/keyfile"
	"gopkg.d7z.net/waysplice/internal/limits"
	"gopkg.d7z.net/waysplice/pki"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
)

func (s *signing) importAuthority() {
	s.chooseAuthority("")
}

func (s *signing) chooseAuthority(expected string) {
	title, keep := "ca.import", s.page
	if expected != "" {
		title, keep = "request.import", s.page.parent
	}
	chooseInput(s.client, inputPrompt{title: s.T(title)}, func(r io.Reader) (issuer.Authority, error) {
		data, err := limits.CertificateFile.Read(r)
		if err != nil {
			return issuer.Authority{}, err
		}
		chain, err := pki.ParseCertificatesPEM(data)
		if err != nil {
			return issuer.Authority{}, err
		}
		return issuer.ParseAuthority(chain, time.Now())
	}, func(a issuer.Authority) error {
		dir := issuer.RequestDirectory(a.Chain[0].RawSubjectPublicKeyInfo)
		if expected != "" && (a.Role == issuer.Root || dir != expected) {
			return i18n.Problem{Code: "error.keyMismatch"}
		}
		if len(s.CAs[a.ID()].Key) > 0 {
			return i18n.Problem{Code: "error.duplicate"}
		}
		if pending, ok := s.Pending[dir]; ok && a.Role != issuer.Root {
			s.confirmCARequest(pending, a, keep)
		} else {
			s.importCAForm(a)
		}
		return nil
	})
}

func (s *signing) privateKey(a issuer.Authority) {
	id := a.ID()
	s.browse(s.T("ca.key"), func() fyne.CanvasObject {
		a := s.CAs[id]
		cert := a.Chain[0]
		body := container.NewVBox(card(panel, container.NewVBox(
			wrappedHeading(s.caLabel(a, true)),
			bodyText(certificateAlgorithms(cert.PublicKey, cert.PublicKeyAlgorithm, cert.SignatureAlgorithm)))),
			action(s.T("ca.passwordChange"), theme.LoginIcon(), func() {
				old, pass := secretField(s.T("ca.password")), secretField(s.T("ca.newPass"))
				e := s.edit(s.T("ca.passwordChange"), container.NewVBox(
					wrappedHeading(s.caLabel(a, true)), bodyText(s.T("ca.password")), old, bodyText(s.T("ca.newPass")), pass))
				e.watch(old, pass)
				e.submit.OnTapped = func() {
					before, after := old.Text, pass.Text
					old.SetText("")
					pass.SetText("")
					s.editCA(a, e.parent, func(next *issuer.Authority) error { return next.SetKey(a.Key, before, after) })
				}
			}),
			action(s.T("ca.exportKey"), theme.DocumentSaveIcon(), func() {
				s.saveFile(workspace.PortableName(a.Name)+".key", bytes.Clone(a.Key), true)
			}))
		remove := action(s.T("ca.removeKey"), theme.ContentRemoveIcon(), func() {
			s.confirm(s.T("ca.removeKeyWarning", a.Name), s.T("ca.removeKey"), func() {
				s.editCA(a, s.page.parent, func(next *issuer.Authority) error { next.Key = nil; return nil })
			})
		})
		remove.Importance = widget.DangerImportance
		body.Add(remove)
		return body
	})
}

func (s *signing) importCAForm(a issuer.Authority) {
	existing, exists := s.CAs[a.ID()]
	title := s.T("ca.import")
	if exists {
		a = existing
		title = s.T("ca.addKey")
	}
	body := container.NewVBox(wrappedHeading(a.Name), bodyText(s.caRole(a.Role)))
	body.Add(kvRow(s.T("ca.expires"), bodyText(a.Expires().Local().Format(time.DateOnly))))
	if len(a.Chain) > 1 {
		var names []string
		for _, parent := range a.Chain[1:] {
			names = append(names, parent.Subject.CommonName)
		}
		body.Add(kvRow(s.T("ca.parent"), bodyText(strings.Join(names, " → "))))
	}
	body.Add(s.fingerprint(s.T("identity.root"), a.RootID()))
	if a.Role != issuer.Root {
		body.Add(s.fingerprint("X.509", a.ID()))
	}
	old := secretField(s.T("ca.password"))
	pass := secretField(s.T("ca.newPass"))
	var key []byte
	oldField := container.NewVBox(bodyText(s.T("ca.password")), old)
	passField := container.NewVBox(bodyText(s.T("ca.newPass")), pass)
	selected := bodyText(s.T("ca.keyReady"))
	selected.Hide()
	body.Add(action(s.T("ca.addKey"), theme.FolderOpenIcon(), func() {
		s.readFile(limits.KeyFile, func(data []byte) error {
			clear(key)
			key = data
			old.SetText("")
			pass.SetText("")
			selected.Show()
			if keyfile.Encrypted(data) {
				oldField.Show()
				pass.SetPlaceHolder(s.T("ca.different"))
			} else {
				oldField.Hide()
				pass.SetPlaceHolder(s.T("ca.newPass"))
			}
			passField.Show()
			return nil
		})
	}))
	body.Add(selected)
	if !exists {
		body.Add(bodyText(s.T("ca.optionalKey")))
	}
	oldField.Hide()
	passField.Hide()
	body.Add(oldField)
	body.Add(passField)
	controls := []fyne.CanvasObject{old, pass}
	var crl, ocsp *valueList
	if !exists {
		var endpoints *fyne.Container
		crl, ocsp, endpoints = s.revocationFields(a)
		body.Add(widget.NewAccordion(widget.NewAccordionItem("CRL / OCSP", endpoints)))
		controls = append(controls, crl, ocsp)
	}
	e := s.edit(title, body)
	e.watch(controls...)
	changed, closePage := e.dirty, e.onClose
	e.dirty = func() bool { return len(key) > 0 || changed() }
	e.onClose = func() {
		clear(key)
		closePage()
	}
	e.submit.OnTapped = func() {
		if exists && len(key) == 0 {
			e.fail(s.T("ca.addKey"))
			return
		}
		before, after := old.Text, pass.Text
		old.SetText("")
		pass.SetText("")
		after = cmp.Or(after, before)
		if exists {
			s.editCA(a, e.parent, func(next *issuer.Authority) error { return next.SetKey(key, before, after) })
			return
		}
		next := a
		next.CRL, next.OCSP = crl.values(), ocsp.values()
		s.commit(e.parent, func(v *issuer.Vault) error {
			if len(key) > 0 {
				if err := next.SetKey(key, before, after); err != nil {
					return err
				}
			}
			return v.Import(next)
		}, func() {
			s.authority(s.CAs[a.ID()])
		})
	}
}

func (s *signing) restore(archive *issuer.Vault) error {
	body := container.NewVBox()
	common := secretField(s.T("ca.password"))
	different := container.NewVBox()
	entries := map[string]*formEntry{}
	addPassword := func(id, label string) {
		field := secretField(s.T("ca.different"))
		entries[id] = field
		different.Add(bodyText(label))
		different.Add(field)
	}
	backup := newSigning(s.client, archive)
	for _, id := range backup.order {
		a := archive.CAs[id]
		label := backup.caLabel(a, true)
		body.Add(bodyText(label))
		if a.Role == issuer.Root {
			body.Add(s.fingerprint(s.T("identity.root"), a.ID()))
		}
		if len(a.Key) > 0 {
			addPassword(id, label)
		}
	}
	for _, id := range slices.Sorted(maps.Keys(archive.Pending)) {
		label := archive.Pending[id].CSR.Subject.CommonName + " · " + s.T("request.pending")
		body.Add(bodyText(label))
		addPassword(id, label)
	}
	if len(entries) > 0 {
		body.Add(bodyText(s.T("ca.password")))
		body.Add(common)
		body.Add(widget.NewAccordion(widget.NewAccordionItem(s.T("ca.different"), different)))
	}
	e := s.edit(s.T("ca.restore"), body)
	e.submit.SetText(s.T("import.confirm"))
	e.submit.OnTapped = func() {
		passwords := map[string]string{"": common.Text}
		common.SetText("")
		for id, entry := range entries {
			passwords[id] = entry.Text
			entry.SetText("")
		}
		s.commit(e.parent, func(v *issuer.Vault) error { return v.Restore(archive, passwords) }, nil)
	}
	return nil
}
