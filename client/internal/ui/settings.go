package ui

import (
	"context"
	"slices"
	"strings"

	"gopkg.d7z.net/waysplice/client/internal/platform"
	"gopkg.d7z.net/waysplice/client/internal/profile"
	"gopkg.d7z.net/waysplice/service"

	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
)

func (c *client) settings(rec profile.Record) {
	if c.busy || c.update.State == platform.Stopping {
		return
	}
	draft := rec
	draft.Profile.Forwards = slices.Clone(rec.Profile.Forwards)
	servers, search := widget.NewEntry(), widget.NewEntry()
	servers.SetPlaceHolder(c.T("dns.placeholder"))
	search.SetPlaceHolder(c.T("dns.optional"))
	servers.SetText(strings.Join(rec.DNS.Servers, ", "))
	search.SetText(strings.Join(rec.DNS.Search, ", "))
	vpn := container.NewVBox(
		widget.NewLabel(c.T("dns.servers")), servers,
		widget.NewLabel(c.T("dns.search")), search,
		bodyText(c.T("dns.hint")),
	)

	mode := widget.NewRadioGroup([]string{"VPN", c.T("network.forward")}, nil)
	mode.Horizontal, mode.Required = true, true
	if mode.MinSize().Width > c.dialogSize(0).Width-32 {
		mode.Horizontal = false
		mode.Refresh()
	}
	mappings := container.NewVBox()
	add := widget.NewButtonWithIcon(c.T("forward.add"), theme.ContentAddIcon(), nil)
	forward := container.NewVBox(add, mappings)
	errLabel := bodyText("")
	errLabel.Importance = widget.DangerImportance
	errLabel.Hide()
	d := c.newEditDialog(c.T("settings.title"), c.T("action.save"), container.NewVBox(mode, vpn, forward, errLabel))
	updateCaption := func() {
		caption := c.T("action.save")
		if c.cancel != nil && c.activeID == rec.ID && rec.RequiresReconnect(draft) {
			caption = c.T("settings.reconnect")
		}
		if d.submit.Text != caption {
			d.submit.SetText(caption)
			c.setDialogButtons(d.CustomDialog, d.cancel, d.submit)
			c.fitDialog(d, d.scroll)
		}
	}
	d.SetOnClosed(c.subscribe(updateCaption))

	var render func()
	render = func() {
		errLabel.Hide()
		mappings.RemoveAll()
		if len(draft.Profile.Forwards) == 0 {
			mappings.Add(bodyText(c.T("forward.empty")))
		}
		for i, rule := range draft.Profile.Forwards {
			edit := action(c.T("action.edit"), theme.DocumentCreateIcon(), func() {
				if c.busy {
					return
				}
				c.editForward(draft, i, func(next service.ForwardRule) {
					draft.Profile.Forwards[i] = next
					render()
				})
			})
			del := action(c.T("action.delete"), theme.DeleteIcon(), func() {
				if c.busy {
					return
				}
				draft.Profile.Forwards = slices.Delete(draft.Profile.Forwards, i, i+1)
				render()
			})
			mappings.Add(card(panel, container.NewVBox(c.forwardLabel(rule), container.NewHBox(edit, del))))
		}
		updateCaption()
		c.fitDialog(d, d.scroll)
	}
	add.OnTapped = func() {
		c.editForward(draft, -1, func(next service.ForwardRule) {
			draft.Profile.Forwards = append(draft.Profile.Forwards, next)
			render()
			d.scroll.ScrollToBottom()
		})
	}
	mode.OnChanged = func(value string) {
		errLabel.Hide()
		if value == mode.Options[0] {
			draft.Profile.Mode = service.ModeVPN
			forward.Hide()
			vpn.Show()
			updateCaption()
			c.fitDialog(d, d.scroll)
		} else {
			draft.Profile.Mode = service.ModeForward
			vpn.Hide()
			forward.Show()
			render()
		}
		d.scroll.ScrollToTop()
	}
	if rec.Profile.Mode == service.ModeForward {
		mode.SetSelected(mode.Options[1])
	} else {
		mode.SetSelected(mode.Options[0])
	}
	updateDNS := func(string) {
		errLabel.Hide()
		draft.DNS = profile.ParseDNS(servers.Text, search.Text)
		if dns, err := draft.DNS.Validate(rec.Info.Routes); err == nil {
			draft.DNS = dns
		}
		updateCaption()
	}
	servers.OnChanged, search.OnChanged = updateDNS, updateDNS

	d.submit.OnTapped = func() {
		next := draft
		if next.Profile.Mode == service.ModeForward {
			if _, err := next.DNS.Validate(next.Info.Routes); err != nil {
				next.DNS = rec.DNS
			}
		}
		next.Profile.Forwards = slices.Clone(draft.Profile.Forwards)
		c.prepareRecord(d, errLabel, c.T("error.settings"), func() (profile.Record, error) {
			err := next.Inspect(context.Background())
			return next, err
		}, mode, servers, search, add)
	}
	c.showDialog(d)
}
