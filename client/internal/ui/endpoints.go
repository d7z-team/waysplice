package ui

import (
	"cmp"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/client/internal/profile"
	"gopkg.d7z.net/waysplice/internal/netlisten"
	"gopkg.d7z.net/waysplice/service"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
)

func endpointText(ep waysplice.Endpoint) string { return ep.Network + "://" + ep.Address.String() }

func endpointStrings(items []waysplice.Endpoint) []string {
	lines := make([]string, len(items))
	for i, ep := range items {
		lines[i] = endpointText(ep)
	}
	return lines
}

func endpointLines(items []waysplice.Endpoint) string {
	return strings.Join(endpointStrings(items), "\n")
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
	return strings.Join(slices.Concat(endpointStrings(l.List()), l.WS), "\n")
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
		c.editEndpoint(draft, profile.Entrypoints, value, apply)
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
	var items []string
	edit := func(value string, apply func(string)) { c.editEndpoint(draft, category, value, apply) }
	var mode *widget.RadioGroup
	var hide *widget.Check
	var defaultUDP, automatic, explicit string
	var refresh func()
	refresh = func() {
		listing.RemoveAll()
		var addresses service.Endpoints
		var ws []string
		if hide != nil || mode.Selected == explicit {
			listing.Add(editList(e, "action.add", items, func(value string) fyne.CanvasObject { return monoText(value) }, edit, func(next []string) { items = next; refresh() }))
			for _, value := range items {
				scheme, addr, _ := strings.Cut(value, "://")
				if strings.EqualFold(scheme, "ws") {
					ws = append(ws, value)
					continue
				}
				ap := netip.MustParseAddrPort(addr)
				if scheme == "udp" {
					addresses.UDP = append(addresses.UDP, ap)
				} else {
					addresses.TCP = append(addresses.TCP, ap)
				}
			}
		}
		switch {
		case hide != nil:
			draft.Profile.Overrides.Publication = &service.EndpointPolicy{Hide: hide.Checked, Endpoints: addresses}
		case mode.Selected == defaultUDP:
			draft.Restore(profile.Listen)
		default:
			draft.Profile.Overrides.Listen = &service.ListenerConfig{Automatic: mode.Selected == automatic, Endpoints: addresses, WS: ws}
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
				items = slices.Concat(endpointStrings(listen.List()), listen.WS)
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
			items = endpointStrings(s.List())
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

func (c *client) editEndpoint(rec profile.Record, category profile.Category, value string, apply func(string)) {
	binding := category == profile.Listen
	choices := []string{"TCP", "UDP"}
	if binding {
		choices = append(choices, "WS")
	} else if category == profile.Entrypoints {
		choices = append(choices, "WS", "WSS")
	}
	protocol := widget.NewRadioGroup(choices, nil)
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
	socketAddress := func() (netip.AddrPort, bool) {
		host := strings.TrimSpace(endpoint.ip.Text)
		if binding && scope.SelectedIndex() != 2 {
			host = scope.Selected
		}
		ip, err := netip.ParseAddr(host)
		port, ok := portNumber(endpoint.port.Text)
		if binding && random.Checked {
			port, ok = 0, true
		}
		return netip.AddrPortFrom(ip, port), err == nil && ok
	}
	protocol.OnChanged = func(name string) {
		scheme := strings.ToLower(name)
		raw := strings.TrimSpace(endpoint.ip.Text)
		previous, suffix, full := strings.Cut(raw, "://")
		if name == "WS" || name == "WSS" {
			if binding {
				scope.Hide()
				random.Hide()
				endpoint.ip.Show()
				endpoint.ip.SetPlaceHolder("ws://127.0.0.1:8080/mesh")
			} else {
				endpoint.ip.SetPlaceHolder(scheme + "://example.com/mesh")
			}
			endpoint.port.Hide()
			if full {
				if !strings.EqualFold(previous, scheme) {
					endpoint.ip.SetText(scheme + "://" + suffix)
				}
			} else if addr, ok := socketAddress(); ok {
				endpoint.ip.SetText((&url.URL{Scheme: scheme, Host: addr.String()}).String())
			}
			return
		}
		if u, err := netlisten.ParseWebSocket(raw, binding); full && err == nil {
			endpoint.ip.SetText(u.Hostname())
			endpoint.port.SetText(strconv.Itoa(int(u.PortNumber)))
			if binding {
				scope.SetSelectedIndex(2)
				random.SetChecked(u.PortNumber == 0)
			}
		}
		endpoint.ip.SetPlaceHolder("IPv4 / IPv6")
		endpoint.port.Show()
		if binding {
			scope.Show()
			random.Show()
			scope.OnChanged(scope.Selected)
			random.OnChanged(random.Checked)
		}
	}
	endpoint.ip.OnChanged = func(s string) {
		address := strings.TrimSpace(s)
		if scheme, host, found := strings.Cut(address, "://"); found {
			scheme = strings.ToUpper(scheme)
			if !slices.Contains(choices, scheme) {
				return
			}
			if protocol.Selected != scheme {
				protocol.SetSelected(scheme)
			}
			address = host
		}
		if protocol.Selected == "WS" || protocol.Selected == "WSS" {
			return
		}
		if port, ok := endpoint.splitAddress(address); ok && binding {
			random.SetChecked(port == 0)
			if endpoint.ip.Text == "0.0.0.0" || endpoint.ip.Text == "::" {
				scope.SetSelected(endpoint.ip.Text)
			} else {
				scope.SetSelectedIndex(2)
			}
		}
	}
	endpoint.ip.SetText(value)
	e := c.edit(c.T(string(category)), body)
	e.watch(body.Objects...)
	e.submit.OnTapped = func() {
		scheme := strings.ToLower(protocol.Selected)
		var text string
		if scheme == "ws" || scheme == "wss" {
			host := strings.TrimSpace(endpoint.ip.Text)
			if prev, suffix, full := strings.Cut(host, "://"); full {
				if !strings.EqualFold(prev, scheme) {
					e.fail(c.T("error.websocket"))
					return
				}
				host = suffix
			}
			text = scheme + "://" + host
		} else {
			addr, ok := socketAddress()
			if !ok {
				e.fail(c.T("error.endpoint"))
				return
			}
			text = scheme + "://" + addr.String()
		}
		if err := rec.ValidateEndpoint(category, value, text); err != nil {
			e.fail(c.Explain(err))
			return
		}
		c.popPages(e.parent)
		apply(text)
	}
}
