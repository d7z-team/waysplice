package ui

import (
	"cmp"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strings"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/client/internal/profile"
	"gopkg.d7z.net/waysplice/internal/limits"
	"gopkg.d7z.net/waysplice/pki"
	"gopkg.d7z.net/waysplice/service"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/theme"
)

func editDenyList[T comparable](e *page, body *fyne.Container, inherited []T, local *[]T, label func(T) string, changed func()) func(T) error {
	c := e.c
	row := func(v T) fyne.CanvasObject { return monoText(label(v)) }
	if len(inherited) > 0 {
		body.Add(heading(c.T("settings.inherited")))
		for _, v := range inherited {
			body.Add(row(v))
		}
		body.Add(heading(c.T("settings.local")))
	}
	list := container.NewStack()
	body.Add(list)
	var set func([]T)
	set = func(items []T) {
		*local = items
		list.RemoveAll()
		list.Add(editableRows(e, items, row, nil, set))
		changed()
	}
	set(*local)
	return func(v T) error {
		if slices.Contains(*local, v) {
			return errors.New(c.T("error.duplicate"))
		}
		e.undo.Hide()
		set(replaceItem(*local, -1, v))
		return nil
	}
}

func (c *client) denyPeers(rec profile.Record, peer waysplice.PeerID) {
	inherited := rec.Base.Settings(service.NodeOverrides{}).DenyPeers
	if rec.ID == "" {
		rec.Profile.Overrides.DenyPeers = inherited
		inherited = nil
	}
	draft := rec
	body := container.NewVBox(bodyText(c.T("deny.hint")))
	field := newFormEntry()
	field.SetPlaceHolder("PeerID")
	pick := c.peerChoices(rec.ID, field, true)
	pick.PlaceHolder = c.T("identity.node")
	e := c.edit(c.T("deny.title"), body)
	changed := e.bindDraft(rec, &draft)
	e.dirty = func() bool { return strings.TrimSpace(field.Text) != "" || rec.Edited(draft) }
	field.OnChanged = func(string) { changed() }
	appendID := editDenyList(e, body, inherited, &draft.Profile.Overrides.DenyPeers, waysplice.PeerID.String, changed)
	body.Add(pick)
	body.Add(field)
	add := func() bool {
		var id waysplice.PeerID
		if err := id.UnmarshalText([]byte(strings.TrimSpace(field.Text))); err != nil || id == (waysplice.PeerID{}) || id == rec.Info.Member.ID {
			e.fail(c.T("deny.invalid"))
			return false
		}
		if err := appendID(id); err != nil {
			e.fail(err.Error())
			return false
		}
		pick.ClearSelected()
		field.SetText("")
		return true
	}
	e.submit.OnTapped = func() {
		if strings.TrimSpace(field.Text) == "" || add() {
			e.saveDraft(draft)
		}
	}
	body.Add(action(c.T("action.add"), theme.ContentAddIcon(), func() { add() }))
	field.OnSubmitted = func(string) { add() }
	if peer != (waysplice.PeerID{}) {
		field.SetText(peer.String())
		add()
	}
}

func (c *client) deniedCertificateText(value string) string {
	chain, err := pki.ParseCertificatesPEM([]byte(value))
	if err != nil || len(chain) != 1 {
		return c.T("deny.single")
	}
	cert := chain[0]
	name := cmp.Or(cert.Subject.CommonName, cert.Issuer.CommonName, "X.509")
	return fmt.Sprintf("%s · SHA-256\n%x", name, sha256.Sum256(cert.Raw))
}

func (c *client) denyCertificates(rec profile.Record) {
	inherited := rec.Base.Settings(service.NodeOverrides{}).DenyCertificates
	if rec.ID == "" {
		rec.Profile.Overrides.DenyCertificates = inherited
		inherited = nil
	}
	draft := rec
	body := container.NewVBox(bodyText(c.T("deny.certHint")))
	e := c.edit(c.T("deny.certificates"), body)
	changed := e.bindDraft(rec, &draft)
	add := editDenyList(e, body, inherited, &draft.Profile.Overrides.DenyCertificates, c.deniedCertificateText, changed)
	body.Add(action(c.T("action.add"), theme.ContentAddIcon(), func() {
		prompt := inputPrompt{title: c.T("deny.certificates"), extensions: []string{".pem", ".crt", ".cer"}}
		chooseInput(c, prompt, limits.CertificateFile.Read, func(data []byte) error {
			chain, err := pki.ParseCertificatesPEM(data)
			if err != nil || len(chain) != 1 {
				return errors.New(c.T("deny.single"))
			}
			return add(string(pki.EncodeCertificatesPEM(chain)))
		})
	}))
}
