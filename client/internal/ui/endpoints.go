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

func (c *client) listenerText(l *service.ListenerConfig) string {
	if l == nil {
		return c.T("listen.default", service.DefaultUDPPort)
	}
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
	entries := cmp.Or(strings.Join(rec.Entrypoints(), "\n"), c.T("label.none"))
	if upstream := peerIDText(settings.UpstreamPeer); upstream != "" {
		entries = c.T("paths.upstream") + " · " + upstream[:12] + "\n" + entries
	}
	relay := c.T("label.off")
	if settings.Relay {
		relay = c.T("label.on")
	}
	list := container.NewVBox()
	newRowButton(c.T("identity.peers"), theme.LoginIcon(), func() { c.editEntrypoints(rec) }).addSummaryTo(list, entries)
	newRowButton(c.T("paths.keepalive"), theme.HistoryIcon(), func() { c.editKeepalive(rec) }).addSummaryTo(list, cmp.Or(addressLines(settings.KeepalivePeers), c.T("label.none")))
	newRowButton(c.T("paths.listen"), theme.StorageIcon(), func() { c.editEndpoints(rec, profile.Listen) }).addSummaryTo(list, c.listenerText(settings.Listen))
	if settings.UpstreamPeer == (waysplice.PeerID{}) {
		published := cmp.Or(endpointLines(settings.Publication.List()), c.T("label.auto"))
		if settings.Publication.Hide {
			published = c.T("publish.hide")
		}
		newRowButton(c.T("publish.title"), theme.UploadIcon(), func() { c.editEndpoints(rec, profile.Publication) }).addSummaryTo(list, published)
	}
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
	settings := rec.Settings()
	entries := container.NewVBox()
	body := container.NewVBox(kvRow(c.T("paths.listen"), bodyText(c.listenerText(settings.Listen))), entries)
	e := c.edit(c.T("identity.peers"), body)
	changed := e.bindDraft(rec, &draft)
	field := newFormEntry()
	field.MultiLine, field.Wrapping = true, fyne.TextWrapBreak
	field.SetPlaceHolder("PeerID")
	field.SetText(peerIDText(settings.UpstreamPeer))
	pick := c.peerChoices(rec.ID, field, true)
	pick.PlaceHolder = c.T("identity.node")
	inherited := rec.Base.Settings(service.NodeOverrides{}).UpstreamPeer
	restore := e.restoreButton(&draft, profile.Upstream, func() {
		field.SetText(peerIDText(inherited))
	})
	if rec.Profile.Overrides.UpstreamPeer == nil {
		restore.Hide()
	}
	var invalid bool
	e.dirty = func() bool { return invalid || rec.Edited(draft) }
	field.OnChanged = func(value string) {
		id, ok := remotePeerID(value, rec.Info.Member.ID)
		invalid = !ok && strings.TrimSpace(value) != ""
		switch {
		case invalid:
			restore.Show()
		case id == inherited:
			draft.Restore(profile.Upstream)
			restore.Hide()
		default:
			draft.Profile.Overrides.UpstreamPeer = &id
			restore.Show()
		}
		changed()
	}
	e.submit.OnTapped = func() {
		if invalid {
			e.fail(c.T("identity.invalidPeer"))
			return
		}
		if err := draft.ValidateUpstream(); err != nil {
			e.fail(c.Explain(err))
			return
		}
		e.checkWarnings(c.pathWarnings(rec, draft), func() { e.saveDraft(draft) })
	}
	body.Add(container.NewVBox(widget.NewSeparator(), widget.NewLabel(c.T("paths.upstream")),
		bodyText(c.T("paths.upstreamHint")), pick, field, restore))

	edit := func(value string, apply func(string)) {
		c.editEndpoint(draft, profile.Entrypoints, value, func(ep waysplice.Endpoint) { apply(endpointText(ep)) })
	}
	var render func()
	render = func() {
		entries.RemoveAll()
		if len(draft.Entrypoints()) == 0 {
			entries.Add(bodyText(c.entryHint(draft)))
		}
		entries.Add(editList(e, "action.add", draft.Entrypoints(), func(value string) fyne.CanvasObject { return monoText(value) }, edit, func(values []string) {
			draft.Profile.Entrypoints = &values
			if slices.Equal(values, draft.Base.Entrypoints) {
				draft.Restore(profile.Entrypoints)
			}
			render()
		}))
		if draft.Profile.Entrypoints != nil {
			entries.Add(e.restoreButton(&draft, profile.Entrypoints, render))
		}
		e.scroll.Refresh()
		changed()
	}
	render()
}

func (e *page) editPeerAddress(rec profile.Record, old netip.Addr, taken func(netip.Addr) bool, apply func(netip.Addr), fields ...fyne.CanvasObject) {
	c := e.c
	ip := newFormEntry()
	ip.SetPlaceHolder(c.T("lookup.placeholder"))
	if old.IsValid() {
		ip.SetText(old.String())
	}
	body := container.NewVBox(c.peerChoices(rec.ID, ip, false), ip)
	for _, field := range fields {
		body.Add(field)
	}
	child := c.edit(e.title.Text, body)
	child.watch(append([]fyne.CanvasObject{ip}, fields...)...)
	child.submit.OnTapped = func() {
		addr, ok := parseIP(ip.Text)
		switch {
		case !ok || rec.Info.TemplateCluster != nil && !rec.Info.TemplateCluster.ValidPrimary(addr):
			child.fail(c.T("lookup.invalid"))
		case addr == rec.Info.Member.IPv4 || addr == rec.Info.Member.IPv6:
			child.fail(c.T("lookup.local"))
		case addr != old && taken(addr):
			child.fail(c.T("error.duplicate"))
		default:
			c.popPages(e)
			apply(addr)
		}
	}
}

func (c *client) editKeepalive(rec profile.Record) {
	draft := rec
	body := container.NewVBox()
	e := c.edit(c.T("paths.keepalive"), body)
	changed := e.bindDraft(rec, &draft)
	edit := func(old netip.Addr, apply func(netip.Addr)) {
		peers := draft.Settings().KeepalivePeers
		e.editPeerAddress(rec, old, func(ip netip.Addr) bool { return slices.Contains(peers, ip) }, apply)
	}
	var render func()
	render = func() {
		body.RemoveAll()
		body.Add(editList(e, "action.add", draft.Settings().KeepalivePeers, func(ip netip.Addr) fyne.CanvasObject { return monoText(ip.String()) }, edit, func(peers []netip.Addr) {
			draft.Profile.Overrides.KeepalivePeers = &peers
			render()
		}))
		if draft.Profile.Overrides.KeepalivePeers != nil {
			body.Add(e.restoreButton(&draft, profile.Keepalive, render))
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
	listing := container.NewVBox()
	var items []waysplice.Endpoint
	edit := func(ep waysplice.Endpoint, apply func(waysplice.Endpoint)) {
		var value string
		if ep.Address.IsValid() {
			value = endpointText(ep)
		}
		c.editEndpoint(draft, category, value, apply)
	}
	var mode *widget.RadioGroup
	var hide *widget.Check
	var defaultUDP, automatic, explicit string
	var refresh func()
	refresh = func() {
		listing.RemoveAll()
		var addresses service.Endpoints
		if hide != nil || mode.Selected == explicit {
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
		switch {
		case hide != nil:
			draft.Profile.Overrides.Publication = &service.EndpointPolicy{Hide: hide.Checked, Endpoints: addresses}
		case mode.Selected == defaultUDP:
			draft.Restore(profile.Listen)
		default:
			draft.Profile.Overrides.Listen = &service.ListenerConfig{Automatic: mode.Selected == automatic, Endpoints: addresses}
		}
		changed()
	}
	var reset func()
	if category == profile.Listen {
		defaultUDP, automatic, explicit = c.listenerText(nil), c.T("paths.automatic"), c.T("listen.explicit")
		modes := []string{automatic, explicit, c.T("listen.outbound")}
		if rec.Base.Settings(service.NodeOverrides{}).Listen == nil {
			modes = append([]string{defaultUDP}, modes...)
		}
		mode = widget.NewRadioGroup(modes, nil)
		mode.Required = true
		body.Add(mode)
		reset = func() {
			listen := draft.Settings().Listen
			items = nil
			if listen != nil {
				items = listen.List()
			}
			mode.OnChanged = nil
			if len(items) == 0 {
				mode.SetSelected(c.listenerText(listen))
			} else {
				mode.SetSelected(explicit)
			}
			mode.OnChanged = func(string) { e.undo.Hide(); refresh() }
			refresh()
		}
		e.submit.OnTapped = func() {
			if mode.Selected == explicit && len(items) == 0 {
				e.fail(c.T("listen.required"))
				return
			}
			if err := draft.ValidateListeners(); err != nil {
				e.fail(c.Explain(err))
				return
			}
			e.saveDraft(draft)
		}
	} else {
		hide = widget.NewCheck(c.T("publish.hide"), nil)
		body.Add(hide)
		body.Add(bodyText(c.T("publish.hint")))
		reset = func() {
			s := draft.Settings().Publication
			items = s.List()
			hide.OnChanged = nil
			hide.SetChecked(s.Hide)
			hide.OnChanged = func(bool) { refresh() }
			refresh()
		}
	}
	body.Add(listing)
	body.Add(e.restoreButton(&draft, category, reset))
	reset()
}

func (c *client) editEndpoint(rec profile.Record, category profile.Category, value string, apply func(waysplice.Endpoint)) {
	binding := category == profile.Listen
	protocol := widget.NewRadioGroup([]string{"TCP", "UDP"}, nil)
	protocol.Required, protocol.Horizontal = true, true
	endpoint := newAddressInput()
	body := container.NewVBox(protocol)
	var scope *widget.Select
	var random *widget.Check
	if binding {
		scope = widget.NewSelect([]string{"0.0.0.0", "::", c.T("listen.specific")}, nil)
		random = widget.NewCheck(c.T("listen.random"), func(on bool) {
			if on {
				endpoint.port.Hide()
			} else {
				endpoint.port.Show()
			}
		})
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
		body.Add(endpoint.ip)
		body.Add(random)
	} else {
		protocol.SetSelected("TCP")
		body.Add(endpoint.ip)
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
	e.watch(body.Objects...)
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
			if ep.Network == "udp" && !settings.Listen.SupportsUDP(ip) {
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
