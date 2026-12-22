package ui

import (
	"slices"
	"strconv"
	"strings"

	"gopkg.d7z.net/waysplice/client/internal/profile"
	"gopkg.d7z.net/waysplice/firewall"
	"gopkg.d7z.net/waysplice/pki"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/widget"
)

func (c *client) ruleSummary(rule firewall.Rule) fyne.CanvasObject {
	proto := strings.ToUpper(rule.Proto)
	if rule.Proto == "any" {
		proto = c.T("firewall.any")
	}
	box := container.NewVBox()
	if rule.Port == "" || rule.Port == "any" {
		box.Add(bodyText(proto))
	} else {
		box.Add(kvRow(proto+"  ·  "+c.T("firewall.port"), monoText(rule.Port)))
	}
	if len(rule.Groups) > 0 {
		box.Add(bodyText(c.T("firewall.groups", strings.Join(rule.Groups, " + "))))
	}
	if rule.CIDR != "" {
		box.Add(kvRow(c.T("firewall.remote"), monoText(rule.CIDR)))
	}
	if rule.LocalCIDR != "" {
		box.Add(kvRow(c.T("firewall.local"), monoText(rule.LocalCIDR)))
	}
	if rule.Peer != "" && rule.Peer != "any" {
		box.Add(widget.NewAccordion(widget.NewAccordionItem(c.T("firewall.peer"), monoText(rule.Peer))))
	} else if len(rule.Groups) == 0 && rule.CIDR == "" {
		box.Add(bodyText(c.T("firewall.anyPeer")))
	}
	return box
}

func (c *client) filterWarnings(old, next *firewall.Config) []string {
	if old.Equal(next) {
		return nil
	}
	if next == nil {
		return []string{c.T("firewall.off")}
	}
	var warnings []string
	if len(next.Inbound) == 0 && (old == nil || len(old.Inbound) > 0) {
		warnings = append(warnings, c.T("firewall.denyIn"))
	}
	if len(next.Outbound) == 0 && (old == nil || len(old.Outbound) > 0) {
		warnings = append(warnings, c.T("firewall.denyOut"))
	}
	return warnings
}

func (c *client) firewall(rec profile.Record) {
	draft := rec
	body := container.NewVBox()
	e := c.edit(c.T("network.firewall"), body)
	changed := e.bindDraft(rec, &draft)
	var render func()
	render = func() {
		body.RemoveAll()
		f := draft.Filter()
		enabled := widget.NewCheck(c.T("firewall.enable"), nil)
		enabled.SetChecked(f != nil)
		enabled.OnChanged = func(on bool) {
			e.undo.Hide()
			if draft.Profile.Firewall == nil {
				cfg := draft.Base.Firewall
				if cfg == nil {
					cfg = &firewall.Config{}
				}
				draft.Profile.Firewall = cfg
			}
			draft.Profile.DisableFirewall = !on
			empty := len(draft.Profile.Firewall.Inbound)+len(draft.Profile.Firewall.Outbound) == 0
			if draft.Filter().Equal(draft.Base.Firewall) && (on || empty) {
				draft.Restore(profile.Firewall)
			}
			render()
		}
		body.Add(enabled)
		if draft.Profile.Firewall != nil || draft.Profile.DisableFirewall {
			body.Add(e.restoreButton(&draft, profile.Firewall, render))
		}
		changed()
		if f == nil {
			body.Add(bodyText(c.T("firewall.off")))
			return
		}
		body.Add(bodyText(c.T("firewall.policy")))
		for i, rules := range [][]firewall.Rule{f.Inbound, f.Outbound} {
			title, empty := c.T("firewall.inbound"), c.T("firewall.denyIn")
			if i == 1 {
				title, empty = c.T("firewall.outbound"), c.T("firewall.denyOut")
			}
			set := func(items []firewall.Rule) {
				cfg := *f
				if i == 0 {
					cfg.Inbound = items
				} else {
					cfg.Outbound = items
				}
				draft.Profile.Firewall = &cfg
				if draft.Base.Firewall.Equal(&cfg) {
					draft.Restore(profile.Firewall)
				}
				e.undo.Hide()
				render()
			}
			body.Add(pad(0, 4, heading(title)))
			if len(rules) == 0 {
				body.Add(bodyText(empty))
			}
			body.Add(editList(e, "firewall.add", rules, c.ruleSummary, func(r firewall.Rule, apply func(firewall.Rule)) { c.editRule(draft, title, r, apply) }, set))
		}
	}
	render()
	e.submit.OnTapped = func() {
		e.checkWarnings(c.filterWarnings(rec.Filter(), draft.Filter()), func() { e.saveDraft(draft) })
	}
}

func (c *client) editRule(rec profile.Record, title string, rule firewall.Rule, apply func(firewall.Rule)) {
	protos := []string{"tcp", "udp", "icmp", "any"}
	protocol := widget.NewSelect([]string{"TCP", "UDP", "ICMP", c.T("firewall.any")}, nil)
	const (
		singlePort = iota
		portRange
		allPorts
	)
	ports := widget.NewSelect([]string{c.T("port.single"), c.T("port.range"), c.T("port.all")}, nil)
	first, last := newFormEntry(), newFormEntry()
	first.SetPlaceHolder("1 – 65535")
	last.SetPlaceHolder("1 – 65535")
	portBox := container.NewVBox(widget.NewLabel(c.T("port.destination")), ports, first, last)
	usesPorts := func() bool {
		proto := protos[protocol.SelectedIndex()]
		return proto == "tcp" || proto == "udp"
	}
	protocol.OnChanged = func(string) {
		if usesPorts() {
			portBox.Show()
		} else {
			portBox.Hide()
		}
	}
	ports.OnChanged = func(string) {
		if ports.SelectedIndex() == allPorts {
			first.Hide()
		} else {
			first.Show()
		}
		if ports.SelectedIndex() == portRange {
			last.Show()
		} else {
			last.Hide()
		}
	}
	protocol.SetSelectedIndex(max(0, slices.Index(protos, rule.Proto)))
	if rule.Port == "any" {
		ports.SetSelectedIndex(allPorts)
	} else {
		a, b, span := strings.Cut(rule.Port, "-")
		first.SetText(a)
		last.SetText(b)
		if span {
			ports.SetSelectedIndex(portRange)
		} else {
			ports.SetSelectedIndex(singlePort)
		}
	}
	peer := newFormEntry()
	peer.SetPlaceHolder("PeerID")
	all := widget.NewCheck(c.T("firewall.anyPeer"), nil)
	all.SetChecked(rule.Peer == "any")
	if rule.Peer != "any" {
		peer.SetText(rule.Peer)
	}
	addGroup, groups := c.ruleGroups(rec, rule.Groups)
	remote := c.rulePrefix("firewall.anyRemote", rule.CIDR)
	local := c.rulePrefix("firewall.anyLocal", rule.LocalCIDR)
	local.ip.SetPlaceHolder(c.T("firewall.primary"))
	pick := c.peerChoices(rec.ID, peer, true)
	all.OnChanged = func(on bool) {
		if on {
			peer.Disable()
			pick.Disable()
		} else {
			peer.Enable()
			pick.Enable()
		}
	}
	all.OnChanged(all.Checked)
	body := container.NewVBox(
		protocol, portBox,
		widget.NewLabel(c.T("firewall.peer")), all, pick, peer,
		bodyText(c.T("firewall.groupHint")), addGroup, groups.Container,
		widget.NewLabel(c.T("firewall.remoteIP")), remote.any, remote.row,
		bodyText(c.T("firewall.localIP")), local.any, local.row,
	)
	e := c.edit(title, body)
	e.watch(protocol, ports, first, last, all, peer, groups, remote.any, remote.ip, remote.bits, local.any, local.ip, local.bits)
	e.submit.OnTapped = func() {
		r := firewall.Rule{Proto: protos[protocol.SelectedIndex()], Peer: strings.TrimSpace(peer.Text), Groups: groups.values()}
		if all.Checked {
			r.Peer = "any"
		} else if r.Peer == "any" {
			e.fail(c.T("firewall.required"))
			return
		}
		if usesPorts() && ports.SelectedIndex() == allPorts {
			r.Port = "any"
		} else if usesPorts() {
			from, ok := portNumber(first.Text)
			if !ok {
				e.fail(c.T("error.port"))
				return
			}
			r.Port = strconv.Itoa(int(from))
			if ports.SelectedIndex() == portRange {
				to, ok := portNumber(last.Text)
				if !ok || to < from {
					e.fail(c.T("error.port"))
					return
				}
				r.Port += "-" + strconv.Itoa(int(to))
			}
		}
		var warnings []string
		var remoteOK, localOK bool
		r.CIDR, remoteOK = remote.value(c, &warnings)
		r.LocalCIDR, localOK = local.value(c, &warnings)
		if !remoteOK || !localOK {
			e.fail(c.T("error.prefix"))
			return
		}
		if r.Peer == "" && len(r.Groups) == 0 && r.CIDR == "" {
			e.fail(c.T("firewall.required"))
			return
		}
		if _, err := firewall.Compile(&firewall.Config{Inbound: []firewall.Rule{r}}); err != nil {
			groups.reset(r.Groups)
			e.fail(c.Explain(err))
			return
		}
		e.checkWarnings(warnings, func() { c.popPages(e.parent); apply(r) })
	}
}

func (c *client) ruleGroups(rec profile.Record, initial []string, known ...string) (*widget.Select, *valueList) {
	groups := &valueList{
		Container: container.NewVBox(), c: c, placeholder: c.T("identity.groups"), changed: func() {},
		normalize: func(name string) (string, error) {
			_, err := pki.CanonicalGroups([]string{name})
			return name, err
		},
	}
	groups.reset(initial)
	known = slices.Clone(known)
	for _, p := range c.knownPeers(rec.ID) {
		known = append(known, p.Groups...)
	}
	if filter := rec.Filter(); filter != nil {
		for _, r := range slices.Concat(filter.Inbound, filter.Outbound) {
			known = append(known, r.Groups...)
		}
	}
	slices.Sort(known)
	addGroup := widget.NewSelect(slices.Compact(known), nil)
	addGroup.PlaceHolder = c.T("identity.groups")
	addGroup.OnChanged = func(g string) {
		if g != "" {
			names := groups.values()
			if !slices.Contains(names, g) {
				groups.reset(append(names, g))
			}
			addGroup.ClearSelected()
		}
	}
	if len(known) == 0 {
		addGroup.Hide()
	}
	return addGroup, groups
}

type rulePrefix struct {
	prefixInput
	any *widget.Check
}

func (c *client) rulePrefix(label, value string) rulePrefix {
	field := c.prefixField(value)
	anyIP := widget.NewCheck(c.T(label), func(on bool) {
		if on {
			field.row.Hide()
		} else {
			field.row.Show()
		}
	})
	if value == "any" {
		field.ip.SetText("")
		anyIP.SetChecked(true)
	}
	return rulePrefix{field, anyIP}
}

func (f rulePrefix) value(c *client, warnings *[]string) (string, bool) {
	if f.any.Checked {
		return "any", true
	}
	prefix, ok := f.read(c, warnings)
	if !prefix.IsValid() {
		return "", ok
	}
	return prefix.String(), true
}
