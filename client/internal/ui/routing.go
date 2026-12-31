package ui

import (
	"cmp"
	"fmt"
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

func (c *client) fixedRouteRows(rec profile.Record) *fyne.Container {
	body := container.NewVBox()
	for _, p := range rec.FixedRoutes() {
		body.Add(kvRow(c.T("network.title"), monoText(p.String())))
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
		member := rec.Info.Member
		settings := draft.Settings()
		outgoing := container.NewVBox()
		if rec.Info.TemplateCluster != nil || len(member.RoutedPrefixes)+len(member.AnycastIPs) > 0 {
			a := settings.Announcements
			value := strings.TrimSpace(addressLines(a.Prefixes) + "\n" + addressLines(a.AnycastIPs))
			newRowButton(c.T("announce.title"), theme.UploadIcon(), func() { c.announcements(&draft, render) }).addSummaryTo(outgoing, cmp.Or(value, c.T("label.none")))
			if draft.Profile.Overrides.Announcements != nil {
				outgoing.Add(e.restoreButton(&draft, profile.Announcements, render))
			}
		}
		newRowButton(c.T("delivery.title"), theme.GridIcon(), func() { c.delivery(&draft, render) }).addSummaryTo(outgoing, cmp.Or(c.deliveryText(settings.Delivery), c.T("label.off")))
		if draft.Profile.Overrides.Delivery != nil {
			outgoing.Add(e.restoreButton(&draft, profile.Delivery, render))
		}
		list.Add(card(panel, outgoing))
		body.Refresh()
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
		if err := draft.ValidateAnnouncements(); err != nil {
			e.fail(c.Explain(err))
			return
		}
		e.checkWarnings(c.defaultRouteWarnings(rec, draft), func() { e.saveDraft(draft) })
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

func (c *client) defaultRouteWarnings(old, next profile.Record) []string {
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

func sortedPathRules(policy waysplice.PathPolicy) []pathRule {
	rules := make([]pathRule, 0, len(policy.Peers))
	for ip, mode := range policy.Peers {
		rules = append(rules, pathRule{ip, mode})
	}
	slices.SortFunc(rules, func(a, b pathRule) int { return a.ip.Compare(b.ip) })
	return rules
}

func (c *client) pathRuleRow(rule pathRule) fyne.CanvasObject {
	return kvRow(c.translateLabel(rule.mode.String()), monoText(rule.ip.String()))
}

func (c *client) pathWarnings(rec, draft profile.Record) []string {
	old, next := rec.Paths(), draft.Paths()
	before, upstream := rec.Settings().UpstreamPeer, draft.Settings().UpstreamPeer
	if before == upstream && old.Equal(next) {
		return nil
	}
	var warnings []string
	for _, peer := range c.knownPeers(rec.ID) {
		v4, v6 := peer.Addresses.IPv4, peer.Addresses.IPv6
		was := old.ModeFor(v4, v6).WithUpstream(peer.Peer, before)
		now := next.ModeFor(v4, v6).WithUpstream(peer.Peer, upstream)
		if now == waysplice.Blocked && was != waysplice.Blocked {
			warnings = append(warnings, c.T("paths.conflict", v4.String(), v6.String()))
		}
	}
	if upstream != (waysplice.PeerID{}) {
		return warnings
	}
	for ip, mode := range next.Peers {
		if mode == waysplice.RelayOnly && old.Peers[ip] != mode {
			warnings = append(warnings, c.T("paths.lost"))
			break
		}
	}
	return warnings
}

func (c *client) pathPolicy(rec profile.Record) {
	draft := rec
	body := container.NewVBox()
	e := c.edit(c.T("lookup.pathPolicy"), body)
	changed := e.bindDraft(rec, &draft)
	defaultModes, peerModes := waysplice.PathPolicyModes()
	modeLabels := func(modes []waysplice.PathMode) []string {
		labels := make([]string, len(modes))
		for i, mode := range modes {
			labels[i] = c.translateLabel(mode.String())
		}
		return labels
	}
	edit := func(rule pathRule, apply func(pathRule)) {
		mode := widget.NewSelect(modeLabels(peerModes), nil)
		hint := bodyText("")
		mode.OnChanged = func(string) {
			rule.mode = peerModes[mode.SelectedIndex()]
			switch rule.mode {
			case waysplice.StaticOnly:
				hint.SetText(c.T("paths.staticOnly"))
			case waysplice.PreferStatic:
				hint.SetText(c.T("paths.preferStatic"))
			default:
				hint.SetText(c.T("paths.both"))
			}
		}
		mode.SetSelectedIndex(slices.Index(peerModes, rule.mode))
		peers := draft.Paths().Peers
		e.editPeerAddress(rec, rule.ip, func(ip netip.Addr) bool {
			_, exists := peers[ip]
			return exists
		}, func(ip netip.Addr) {
			rule.ip = ip
			apply(rule)
		}, mode, hint)
	}
	var render func()
	render = func() {
		policy := draft.Paths()
		body.RemoveAll()
		defaults := widget.NewSelect(modeLabels(defaultModes), nil)
		defaults.SetSelectedIndex(slices.Index(defaultModes, policy.Default))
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
			next.Default = defaultModes[defaults.SelectedIndex()]
			set(next)
		}
		body.Add(widget.NewLabel(c.T("paths.default")))
		body.Add(defaults)
		body.Add(editList(e, "action.add", sortedPathRules(policy), c.pathRuleRow, edit, func(items []pathRule) {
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
		e.checkWarnings(c.pathWarnings(rec, draft), func() { e.saveDraft(draft) })
	}
}

func (c *client) announcements(draft *profile.Record, changed func()) {
	member := draft.Info.Member
	a := draft.Settings().Announcements
	body := container.NewVBox()
	prefixes := c.valueField("CIDR", addressStrings(a.Prefixes), normalizePrefix)
	if len(member.RoutedPrefixes) > 0 {
		pick := widget.NewSelect(addressStrings(member.RoutedPrefixes), nil)
		pick.PlaceHolder = c.T("identity.prefixes")
		pick.OnChanged = func(s string) {
			if s == "" {
				return
			}
			values := prefixes.values()
			if !slices.Contains(values, s) {
				prefixes.reset(append(values, s))
			}
			pick.ClearSelected()
		}
		body.Add(bodyText(c.T("announce.subnet")))
		body.Add(pick)
		body.Add(prefixes.Container)
	}
	if draft.Info.TemplateCluster != nil {
		body.Add(heading(c.T("identity.prefixes")))
		body.Add(prefixes.Container)
	}
	vips := widget.NewCheckGroup(addressStrings(member.AnycastIPs), nil)
	if len(member.AnycastIPs) > 0 {
		vips.SetSelected(addressStrings(a.AnycastIPs))
		body.Add(heading(c.T("identity.anycast")))
		body.Add(vips)
	}
	var addresses *valueList
	if draft.Info.TemplateCluster != nil {
		addresses = c.valueField("IP", addressStrings(a.AnycastIPs), normalizeIP)
		body.Add(bodyText(c.T("ca.pools") + " · " + cmp.Or(addressLines(draft.Info.TemplateCluster.AnycastPools()), c.T("label.none"))))
		body.Add(heading(c.T("identity.anycast")))
		body.Add(addresses.Container)
	}
	e := c.edit(c.T("announce.title"), body)
	if addresses != nil {
		e.watch(prefixes, addresses)
	} else {
		e.watch(prefixes, vips)
	}
	e.submit.OnTapped = func() {
		routes, err := parseValues(prefixes, netip.ParsePrefix)
		if err != nil {
			e.fail(c.T("error.prefix"))
			return
		}
		next := *draft
		ann := &service.RouteAnnouncements{Prefixes: routes}
		if addresses != nil {
			ann.AnycastIPs, err = parseValues(addresses, netip.ParseAddr)
			if err != nil {
				e.fail(c.T("lookup.invalid"))
				return
			}
		} else {
			for _, value := range vips.Selected {
				ann.AnycastIPs = append(ann.AnycastIPs, netip.MustParseAddr(value))
			}
		}
		next.Profile.Overrides.Announcements = ann
		if err := next.ValidateAnnouncements(); err != nil {
			e.fail(c.Explain(err))
			return
		}
		*draft = next
		c.popPages(e.parent)
		changed()
	}
}

func (c *client) delivery(draft *profile.Record, changed func()) {
	d := draft.Settings().Delivery
	broadcast := widget.NewCheck(c.T("delivery.broadcast"), nil)
	broadcast.SetChecked(d.Broadcast)
	groups := c.valueField("239.1.2.3 / ff05::1", addressStrings(d.Groups), normalizeIP)
	section := container.NewVBox(heading(c.T("delivery.groups")), groups.Container)
	section.Hide()
	multi := widget.NewCheck(c.T("delivery.multicast"), func(on bool) {
		if on {
			section.Show()
		} else {
			section.Hide()
		}
	})
	multi.SetChecked(d.Multicast)
	e := c.edit(c.T("delivery.title"), container.NewVBox(broadcast, multi, section))
	e.watch(broadcast, multi, groups)
	e.submit.OnTapped = func() {
		addresses, err := parseValues(groups, netip.ParseAddr)
		if err != nil || profile.ValidateSubscriptions(addresses) != nil {
			section.Show()
			e.fail(c.T("delivery.invalid"))
			return
		}
		save := func() {
			draft.Profile.Overrides.Delivery = &service.GroupDelivery{Broadcast: broadcast.Checked, Multicast: multi.Checked, Groups: addresses}
			c.popPages(e.parent)
			changed()
		}
		if draft.ID == "" && !multi.Checked && len(addresses) > 0 {
			c.confirm(c.T("delivery.clear"), e.submit.Text, func() { addresses = nil; save() })
			return
		}
		save()
	}
}
