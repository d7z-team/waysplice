package ui

import (
	"cmp"
	"net/netip"
	"slices"
	"strings"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/client/internal/profile"
	"gopkg.d7z.net/waysplice/service"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
)

func endpointText(ep waysplice.Endpoint) string { return ep.Network + "://" + ep.Address.String() }

func endpointLines(items []waysplice.Endpoint) string {
	lines := make([]string, len(items))
	for i, ep := range items {
		lines[i] = endpointText(ep)
	}
	return strings.Join(lines, "\n")
}

func (c *client) listenerText(l service.ListenerConfig) string {
	if l.Automatic {
		return c.T("paths.automatic")
	}
	if l.DialOnly() {
		return c.T("listen.outbound")
	}
	return endpointLines(l.List())
}

func (c *client) pathActions(rec profile.Record) *fyne.Container {
	settings := rec.Settings()
	published := cmp.Or(endpointLines(settings.Publication.List()), c.T("label.auto"))
	if settings.Publication.Hide {
		published = c.T("publish.hide")
	}
	relay := c.T("label.off")
	if settings.Relay {
		relay = c.T("label.on")
	}
	list := container.NewVBox()
	newRowButton(c.T("identity.peers"), theme.LoginIcon(), func() { c.editEntrypoints(rec) }).addSummaryTo(list, cmp.Or(strings.Join(rec.Entrypoints(), "\n"), c.T("label.none")))
	newRowButton(c.T("paths.listen"), theme.StorageIcon(), func() { c.editEndpoints(rec, profile.Listen) }).addSummaryTo(list, c.listenerText(settings.Listen))
	newRowButton(c.T("publish.title"), theme.UploadIcon(), func() { c.editEndpoints(rec, profile.Publication) }).addSummaryTo(list, published)
	newRowButton(c.T("lookup.pathPolicy"), theme.GridIcon(), func() { c.pathPolicy(rec) }).addSummaryTo(list, c.translateLabel(rec.Paths().Default.String()))
	newRowButton(c.T("relay.title"), theme.MailForwardIcon(), func() { c.editRelay(rec) }).addSummaryTo(list, relay)
	return list
}

func (c *client) entryHint(rec profile.Record) string {
	if entries := rec.Entrypoints(); len(entries) != 0 {
		return strings.Join(entries, "\n")
	}
	if rec.Settings().Listen.DialOnly() {
		return c.T("paths.noEntry")
	}
	return c.T("identity.passive")
}

func (c *client) editEntrypoints(rec profile.Record) {
	draft := rec
	body := container.NewVBox()
	e := c.edit(c.T("identity.peers"), body)
	changed := e.bindDraft(rec, &draft)
	var render func()
	render = func() {
		body.RemoveAll()

		body.Add(kvRow(c.T("paths.listen"), bodyText(c.listenerText(rec.Settings().Listen))))
		if len(draft.Entrypoints()) == 0 {
			body.Add(bodyText(c.entryHint(draft)))
		}
		edit := func(value string, apply func(string)) {
			c.editEndpoint(draft, profile.Entrypoints, value, func(ep waysplice.Endpoint) { apply(endpointText(ep)) })
		}
		body.Add(editList(e, "action.add", draft.Entrypoints(), func(value string) fyne.CanvasObject { return monoText(value) }, edit, func(values []string) {
			draft.Profile.Entrypoints = &values
			if slices.Equal(values, draft.Base.Entrypoints) {
				draft.Restore(profile.Entrypoints)
			}
			render()
		}))
		if draft.Profile.Entrypoints != nil {
			body.Add(e.restoreButton(&draft, profile.Entrypoints, render))
		}
		changed()
	}
	render()
}

func (c *client) editRelay(rec profile.Record) {
	draft := rec
	enabled := widget.NewCheck(c.T("identity.relayAllowed"), nil)
	enabled.SetChecked(rec.Settings().Relay)
	body := container.NewVBox(enabled)
	e := c.edit(c.T("relay.title"), body)
	changed := e.bindDraft(rec, &draft)
	enabled.OnChanged = func(on bool) { draft.Profile.Overrides.Relay = &on; changed() }
	body.Add(e.restoreButton(&draft, profile.Relay, func() { enabled.SetChecked(draft.Settings().Relay); changed() }))
}

func (c *client) editEndpoints(rec profile.Record, category profile.Category) {
	draft := rec
	body := container.NewVBox()
	e := c.edit(c.T(string(category)), body)
	changed := e.bindDraft(rec, &draft)
	mode := widget.NewRadioGroup([]string{c.T("paths.automatic"), c.T("listen.explicit"), c.T("listen.outbound")}, nil)
	mode.Required = true
	hide := widget.NewCheck(c.T("publish.hide"), nil)
	listing := container.NewVBox()
	binding := category == profile.Listen
	if binding {
		body.Add(mode)
	} else {
		body.Add(hide)
		body.Add(bodyText(c.T("publish.hint")))
	}
	body.Add(listing)
	var items []waysplice.Endpoint
	edit := func(ep waysplice.Endpoint, apply func(waysplice.Endpoint)) {
		var value string
		if ep.Address.IsValid() {
			value = endpointText(ep)
		}
		c.editEndpoint(draft, category, value, apply)
	}
	var refresh func()
	refresh = func() {
		listing.RemoveAll()
		var addresses service.Endpoints
		explicit := mode.Selected == mode.Options[1]
		if !binding || explicit {
			listing.Add(editList(e, "action.add", items, func(ep waysplice.Endpoint) fyne.CanvasObject {
				return monoText(endpointText(ep))
			}, edit, func(next []waysplice.Endpoint) {
				items = next
				refresh()
			}))
			for _, ep := range items {
				if ep.Network == "udp" {
					addresses.UDP = append(addresses.UDP, ep.Address)
				} else {
					addresses.TCP = append(addresses.TCP, ep.Address)
				}
			}
		}
		if binding {
			draft.Profile.Overrides.Listen = &service.ListenerConfig{Automatic: mode.Selected == mode.Options[0], Endpoints: addresses}
		} else {
			draft.Profile.Overrides.Publication = &service.EndpointPolicy{Hide: hide.Checked, Endpoints: addresses}
		}
		changed()
	}
	reset := func() {
		s := draft.Settings()
		if binding {
			items = s.Listen.List()
			switch {
			case s.Listen.Automatic:
				mode.SetSelected(mode.Options[0])
			case s.Listen.DialOnly():
				mode.SetSelected(mode.Options[2])
			default:
				mode.SetSelected(mode.Options[1])
			}
		} else {
			items = s.Publication.List()
			hide.SetChecked(s.Publication.Hide)
		}
		refresh()
	}
	reset()
	mode.OnChanged = func(string) { e.undo.Hide(); refresh() }
	hide.OnChanged = func(bool) { refresh() }
	body.Add(e.restoreButton(&draft, category, reset))
	e.submit.OnTapped = func() {
		if binding {
			if mode.Selected == mode.Options[1] && len(items) == 0 {
				e.fail(c.T("listen.required"))
				return
			}
			if err := draft.ValidateListeners(); err != nil {
				e.fail(c.Explain(err))
				return
			}
		}
		e.saveDraft(draft)
	}
}

func (c *client) editEndpoint(rec profile.Record, category profile.Category, value string, apply func(waysplice.Endpoint)) {
	binding := category == profile.Listen
	protocol := widget.NewRadioGroup([]string{"TCP", "UDP"}, nil)
	protocol.Required, protocol.Horizontal = true, true
	protocol.SetSelected("TCP")
	endpoint := newAddressInput()
	body := container.NewVBox(protocol)
	scope := widget.NewSelect([]string{"0.0.0.0", "::", c.T("listen.specific")}, nil)
	random := widget.NewCheck(c.T("listen.random"), func(on bool) {
		if on {
			endpoint.port.Hide()
		} else {
			endpoint.port.Show()
		}
	})
	if binding {
		scope.OnChanged = func(string) {
			if scope.SelectedIndex() == 2 {
				endpoint.ip.Show()
			} else {
				endpoint.ip.Hide()
			}
		}
		scope.SetSelectedIndex(2)
		protocol.SetSelected("UDP")
		random.SetChecked(true)
		body.Add(scope)
	}
	body.Add(endpoint.ip)
	if binding {
		body.Add(random)
	}
	body.Add(endpoint.port)
	if category == profile.Entrypoints {
		body.Add(bodyText(c.T("paths.trusted")))
	}
	endpoint.ip.OnChanged = func(s string) {
		address := strings.TrimSpace(s)
		if scheme, host, found := strings.Cut(address, "://"); found {
			scheme = strings.ToUpper(scheme)
			if scheme != "TCP" && scheme != "UDP" {
				return
			}
			protocol.SetSelected(scheme)
			address = host
		}
		if port, ok := endpoint.splitAddress(address); ok && binding {
			random.SetChecked(port == 0)
			if endpoint.ip.Text == "0.0.0.0" || endpoint.ip.Text == "::" {
				scope.SetSelected(endpoint.ip.Text)
			}
		}
	}
	endpoint.ip.SetText(value)
	e := c.edit(c.T(string(category)), body)
	e.watch(protocol, scope, endpoint.ip, endpoint.port, random)
	e.submit.OnTapped = func() {
		address := strings.TrimSpace(endpoint.ip.Text)
		if binding && scope.SelectedIndex() != 2 {
			address = scope.Selected
		}
		ip, err := netip.ParseAddr(address)
		port, ok := portNumber(endpoint.port.Text)
		if binding && random.Checked {
			port, ok = 0, true
		}
		ep := waysplice.Endpoint{Network: strings.ToLower(protocol.Selected), Address: netip.AddrPortFrom(ip, port)}
		if err != nil || !ok || ip.Is4In6() || ip.IsMulticast() || !binding && !ep.Valid() {
			e.fail(c.T("error.endpoint"))
			return
		}
		settings := rec.Settings()
		switch category {
		case profile.Entrypoints:
			text := endpointText(ep)
			if text != value && slices.Contains(rec.Entrypoints(), text) {
				e.fail(c.T("error.duplicate"))
				return
			}
			if ep.Network == "udp" && !settings.Listen.Automatic && !settings.Listen.SupportsUDP(ip) {
				e.fail(c.T("paths.udp"))
				return
			}
		case profile.Listen:
			if rec.Profile.Mode == service.ModeVPN && port != 0 && port < 1024 {
				e.fail(c.T("listen.port"))
				return
			}
			for _, other := range settings.Listen.List() {
				if ep.Network == other.Network && ip.Is4() == other.Address.Addr().Is4() && value != endpointText(other) {
					e.fail(c.T("listen.family"))
					return
				}
			}
		case profile.Publication:
			if value != endpointText(ep) && slices.Contains(settings.Publication.List(), ep) {
				e.fail(c.T("error.duplicate"))
				return
			}
		}
		c.popPages(e.parent)
		apply(ep)
	}
}
