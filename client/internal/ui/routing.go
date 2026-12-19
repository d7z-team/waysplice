package ui

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/client/internal/profile"
	"gopkg.d7z.net/waysplice/service"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/widget"
)

func (c *client) entryHint(rec profile.Record) string {
	if entries := rec.Entrypoints(); len(entries) != 0 {
		return strings.Join(entries, "\n")
	}
	if rec.Info.Listen != nil && len(rec.Info.Listen) == 0 {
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

		body.Add(kvRow(c.T("paths.listen"), bodyText(c.listenerText(rec.Info))))
		if len(draft.Entrypoints()) == 0 {
			body.Add(bodyText(c.entryHint(draft)))
		}
		edit := func(value string, apply func(string)) { c.editEntry(draft, value, apply) }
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

func (c *client) editEntry(rec profile.Record, value string, apply func(string)) {
	protocol := widget.NewRadioGroup([]string{"TCP", "UDP"}, nil)
	protocol.Required, protocol.Horizontal = true, true
	protocol.SetSelected("TCP")
	endpoint := newAddressInput()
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
		endpoint.splitAddress(address)
	}
	endpoint.ip.SetText(value)
	e := c.edit(c.T("identity.peers"), container.NewVBox(protocol, endpoint.ip, endpoint.port, bodyText(c.T("paths.trusted"))))
	e.watch(protocol, endpoint.ip, endpoint.port)
	e.submit.OnTapped = func() {
		ap, ok := endpoint.address()
		ep := waysplice.Endpoint{Network: strings.ToLower(protocol.Selected), Address: ap}
		if !ok || !ep.Valid() {
			e.fail(c.T("error.endpoint"))
			return
		}
		entry := ep.Network + "://" + ep.Address.String()
		if value != entry && slices.Contains(rec.Entrypoints(), entry) {
			e.fail(c.T("error.duplicate"))
			return
		}
		if ep.Network == "udp" && rec.Info.Listen != nil && !slices.ContainsFunc(rec.Info.Listen, func(l waysplice.Endpoint) bool {
			return l.Network == "udp" && l.Address.Addr().Is4() == ap.Addr().Is4()
		}) {
			e.fail(c.T("paths.udp"))
			return
		}
		c.popPages(e.parent)
		apply(entry)
	}
}

func (c *client) fixedRouteRows(rec profile.Record) *fyne.Container {
	body := container.NewVBox()
	for _, p := range rec.FixedRoutes() {
		body.Add(kvRow(c.T("network.title"), monoText(p.String())))
	}
	for _, p := range rec.Info.Advertise {
		body.Add(kvRow(c.T("route.advertised"), monoText(p.String())))
	}
	return body
}

func (c *client) routeRow(r waysplice.ImportedRoute) fyne.CanvasObject {
	via := c.T("route.auto")
	if r.Via.IsValid() {
		via = c.T("route.via", r.Via.String())
	}
	return kvRow(via, monoText(r.Prefix.String()))
}

func (c *client) routes(rec profile.Record, title string) {
	draft := rec
	list := container.NewVBox()
	exits := dynamicKVRow(c.T("route.current"))
	scope := bodyText("")
	body := container.NewVBox(scope, exits.row, c.fixedRouteRows(rec))
	body.Add(heading(c.T("route.accept")))
	body.Add(list)
	e := c.edit(title, body)
	changed := e.bindDraft(rec, &draft)
	c.subscribe(func() {
		routes := c.update.Result.Snapshot.Exits
		if rec.ID == "" || c.activeID != rec.ID || len(routes) == 0 {
			exits.row.Hide()
			return
		}
		lines := make([]string, len(routes))
		for i, exit := range routes {
			state := c.T("route.waiting")
			if exit.Established > 0 {
				state = c.T("route.established")
			} else if exit.Advertised > 0 {
				state = c.T("label.discovered")
			}
			lines[i] = exit.Prefix.String() + "  " + state
		}
		exits.setText(strings.Join(lines, "\n"))
		if !exits.row.Visible() {
			exits.row.Show()
			// A row hidden on first paint has no cached canvas for Refresh.
			c.window.Canvas().Refresh(exits.row)
		}
	})
	dns, validate := c.dnsFields(&draft, draft.InterfaceRoutes, changed)
	body.Add(dns)
	dns.Hide()
	var render func()
	render = func() {
		list.RemoveAll()
		scope.SetText(fmt.Sprintf("%s  ·  MTU %d", c.routeScope(draft), rec.Info.MTU))
		edit := func(route waysplice.ImportedRoute, apply func(waysplice.ImportedRoute)) {
			c.editRoute(draft, route, apply)
		}
		items := editList(e, "action.add", draft.Imports(), c.routeRow, edit, func(routes []waysplice.ImportedRoute) {
			draft.Profile.Imports = new(waysplice.ImportedRoutes(routes))
			if slices.Equal(routes, draft.Base.Imports) {
				draft.Restore(profile.Routes)
			}
			render()
		})
		list.Add(items)
		if draft.Profile.Imports != nil {
			list.Add(e.restoreButton(&draft, profile.Routes, render))
		}
		changed()
		if _, err := draft.DNS.Validate(draft.InterfaceRoutes()); err != nil {
			dns.Show()
			e.fail(c.Explain(err))
		}
	}
	render()
	e.submit.OnTapped = func() {
		if err := validate(); err != nil {
			dns.Show()
			e.fail(c.Explain(err))
			return
		}
		e.checkWarnings(c.defaultWarnings(rec, draft), func() { e.saveDraft(draft) })
	}
}

func (c *client) editRoute(draft profile.Record, route waysplice.ImportedRoute, apply func(waysplice.ImportedRoute)) {
	prefix := ""
	if route.Prefix.IsValid() {
		prefix = route.Prefix.String()
	}
	field := c.prefixField(prefix)
	via := newFormEntry()
	via.SetPlaceHolder(c.T("route.auto"))
	if route.Via.IsValid() {
		via.SetText(route.Via.String())
	}
	e := c.edit(c.T("route.accept"), container.NewVBox(field.row, widget.NewLabel(c.T("route.gateway")), c.peerChoices(draft.ID, via, false), via))
	e.watch(field.ip, field.bits, via)
	e.submit.OnTapped = func() {
		var warnings []string
		prefix, ok := field.read(c, &warnings)
		if !ok || !prefix.IsValid() {
			e.fail(c.T("error.prefix"))
			return
		}
		r := waysplice.ImportedRoute{Prefix: prefix}
		for _, other := range draft.Imports() {
			if other.Prefix == r.Prefix && other != route {
				e.fail(c.T("error.duplicate"))
				return
			}
		}
		if value := strings.TrimSpace(via.Text); value != "" {
			ip, ok := parseIP(value)
			if !ok {
				e.fail(c.T("lookup.invalid"))
				return
			}
			r.Via = ip
		}
		e.checkWarnings(warnings, func() { c.popPages(e.parent); apply(r) })
	}
}

func (c *client) defaultWarnings(old, next profile.Record) []string {
	var warnings []string
	if next.Profile.Mode == service.ModeVPN {
		for _, route := range next.Imports() {
			if route.Prefix.Bits() == 0 && (old.Profile.Mode != service.ModeVPN || !slices.Contains(old.Imports(), route)) {
				warnings = append(warnings, c.T("route.default", route.Prefix.String()))
			}
		}
	}
	return warnings
}

type pathRule struct {
	ip   netip.Addr
	mode waysplice.PathMode
}

func (c *client) pathPolicy(rec profile.Record) {
	draft := rec
	body := container.NewVBox()
	e := c.edit(c.T("lookup.pathPolicy"), body)
	changed := e.bindDraft(rec, &draft)
	modes := []string{c.T("label.auto"), c.T("label.direct-only"), c.T("label.relay-only")}
	edit := func(rule pathRule, apply func(pathRule)) {
		ip := newFormEntry()
		ip.SetPlaceHolder(c.T("lookup.placeholder"))
		if rule.ip.IsValid() {
			ip.SetText(rule.ip.String())
		}
		mode := widget.NewSelect(modes, nil)
		mode.SetSelectedIndex(int(rule.mode))
		child := c.edit(c.T("lookup.pathPolicy"), container.NewVBox(c.peerChoices(rec.ID, ip, false), ip, mode, bodyText(c.T("paths.both"))))
		child.watch(ip, mode)
		child.submit.OnTapped = func() {
			addr, ok := parseIP(ip.Text)
			if !ok {
				child.fail(c.T("lookup.invalid"))
				return
			}
			if _, exists := draft.Paths().Peers[addr]; exists && addr != rule.ip {
				child.fail(c.T("error.duplicate"))
				return
			}
			c.popPages(e)
			apply(pathRule{addr, waysplice.PathMode(mode.SelectedIndex())})
		}
	}
	var render func()
	render = func() {
		policy := draft.Paths()
		body.RemoveAll()
		defaults := widget.NewSelect(modes[:2], nil)
		defaults.SetSelectedIndex(int(policy.Default))
		set := func(p waysplice.PathPolicy) {
			draft.Profile.PathPolicy = &p
			if p.Equal(draft.Base.PathPolicy) {
				draft.Restore(profile.Paths)
			}
			render()
		}
		defaults.OnChanged = func(string) {
			e.undo.Hide()
			next := policy
			next.Default = waysplice.PathMode(defaults.SelectedIndex())
			set(next)
		}
		body.Add(widget.NewLabel(c.T("paths.default")))
		body.Add(defaults)
		var rules []pathRule
		for ip, mode := range policy.Peers {
			rules = append(rules, pathRule{ip, mode})
		}
		slices.SortFunc(rules, func(a, b pathRule) int { return a.ip.Compare(b.ip) })
		label := func(rule pathRule) fyne.CanvasObject {
			return monoText(rule.ip.String() + "  ·  " + modes[rule.mode])
		}
		body.Add(editList(e, "action.add", rules, label, edit, func(items []pathRule) {
			next := draft.Paths()
			next.Peers = make(map[netip.Addr]waysplice.PathMode, len(items))
			for _, rule := range items {
				next.Peers[rule.ip] = rule.mode
			}
			set(next)
		}))
		if draft.Profile.PathPolicy != nil {
			body.Add(e.restoreButton(&draft, profile.Paths, render))
		}
		changed()
	}
	render()
	e.submit.OnTapped = func() {
		policy := draft.Paths()
		var warnings []string
		for _, peer := range c.knownPeers(rec.ID) {
			a, b := policy.Peers[peer.Addresses.IPv4], policy.Peers[peer.Addresses.IPv6]
			if a != waysplice.Auto && b != waysplice.Auto && a != b {
				warnings = append(warnings, c.T("paths.conflict", peer.Addresses.IPv4.String(), peer.Addresses.IPv6.String()))
			}
		}
		for ip, mode := range policy.Peers {
			if mode == waysplice.RelayOnly && rec.Paths().Peers[ip] != mode {
				warnings = append(warnings, c.T("paths.lost"))
				break
			}
		}
		e.checkWarnings(warnings, func() { e.saveDraft(draft) })
	}
}
