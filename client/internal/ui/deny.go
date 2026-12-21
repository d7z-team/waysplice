package ui

import (
	"slices"
	"strings"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/client/internal/profile"
	"gopkg.d7z.net/waysplice/service"

	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/theme"
)

func (c *client) denyPeers(rec profile.Record, peer waysplice.PeerID) {
	inherited := rec.Base.Settings(service.NodeOverrides{}).DenyPeers
	if rec.ID == "" {
		rec.Profile.Overrides.DenyPeers = inherited
		inherited = nil
	}
	draft := rec
	body := container.NewVBox(bodyText(c.T("deny.hint")))
	if len(inherited) > 0 {
		body.Add(heading(c.T("settings.inherited")))
		body.Add(monoText(addressLines(inherited)))
		body.Add(heading(c.T("settings.local")))
	}
	list := container.NewVBox()
	field := newFormEntry()
	field.SetPlaceHolder("PeerID")
	pick := c.peerChoices(rec.ID, field, true)
	pick.PlaceHolder = c.T("identity.node")
	body.Add(list)
	body.Add(pick)
	body.Add(field)
	e := c.edit(c.T("deny.title"), body)
	changed := e.bindDraft(rec, &draft)
	e.dirty = func() bool { return strings.TrimSpace(field.Text) != "" || rec.Edited(draft) }
	field.OnChanged = func(string) { changed() }
	var render func()
	render = func() {
		list.RemoveAll()
		ids := draft.Profile.Overrides.DenyPeers
		for i, id := range ids {
			list.Add(container.NewBorder(nil, nil, nil, action("", theme.DeleteIcon(), func() {
				draft.Profile.Overrides.DenyPeers = slices.Delete(slices.Clone(ids), i, i+1)
				render()
				e.undo.OnTapped = func() { draft.Profile.Overrides.DenyPeers = ids; e.undo.Hide(); render() }
				e.undo.Show()
			}), monoText(id.String())))
		}
		changed()
	}
	add := func() bool {
		var id waysplice.PeerID
		if err := id.UnmarshalText([]byte(strings.TrimSpace(field.Text))); err != nil || id == (waysplice.PeerID{}) || id == rec.Info.Member.ID {
			e.fail(c.T("deny.invalid"))
			return false
		}
		ids := draft.Profile.Overrides.DenyPeers
		if slices.Contains(ids, id) {
			e.fail(c.T("error.duplicate"))
			return false
		}
		draft.Profile.Overrides.DenyPeers = append(slices.Clone(ids), id)
		pick.ClearSelected()
		field.SetText("")
		e.undo.Hide()
		render()
		return true
	}
	e.submit.OnTapped = func() {
		if strings.TrimSpace(field.Text) != "" && !add() {
			return
		}
		e.saveDraft(draft)
	}
	body.Add(action(c.T("action.add"), theme.ContentAddIcon(), func() { add() }))
	field.OnSubmitted = func(string) { add() }
	render()
	if peer != (waysplice.PeerID{}) {
		field.SetText(peer.String())
		add()
	}
}
