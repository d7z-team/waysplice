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
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
)

func (c *client) ruleSummary(rule firewall.Rule) fyne.CanvasObject {
	proto := strings.ToUpper(rule.Proto)
	if rule.Proto == "any" {
		proto = c.T("firewall.any")
	}
	switch rule.Direction {
	case firewall.ForwardIn:
		proto = c.T("firewall.toLAN") + " · " + proto
	case firewall.ForwardOut:
		proto = c.T("firewall.toMesh") + " · " + proto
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
		label := c.T("firewall.local")
		if rule.Direction != "" {
			label = c.T("firewall.downstream")
		}
		box.Add(kvRow(label, monoText(rule.LocalCIDR)))
	}
	if rule.Peer != "" && rule.Peer != "any" {
		box.Add(widget.NewAccordion(widget.NewAccordionItem(c.T("firewall.peer"), monoText(rule.Peer))))
	} else if len(rule.Groups) == 0 && rule.CIDR == "" {
		box.Add(bodyText(c.T("firewall.anyPeer")))
	}
	return box
}

func (c *client) firewallWarnings(old, next firewall.Config) []string {
	var warnings []string
	if len(next.Inbound) == 0 && len(old.Inbound) > 0 {
		warnings = append(warnings, c.T("firewall.denyIn"))
	}
	if next.Outbound == nil && old.Outbound != nil {
		warnings = append(warnings, c.T("firewall.allowOut"))
	} else if next.Outbound != nil && len(next.Outbound) == 0 && (old.Outbound == nil || len(old.Outbound) > 0) {
		warnings = append(warnings, c.T("firewall.denyOut"))
	}
	if len(next.Forward) == 0 && len(old.Forward) > 0 {
		warnings = append(warnings, c.T("firewall.denyForward"))
	}
	return warnings
}

func (c *client) firewallSummary(f firewall.Config) string {
	out := strconv.Itoa(len(f.Outbound))
	if f.Outbound == nil {
		out = c.T("firewall.all")
	}
	return c.T("firewall.summary", len(f.Inbound), out, len(f.Forward))
}

type ruleSection struct {
	key, empty string
	rules      []firewall.Rule
}

func firewallSections(f firewall.Config) []ruleSection {
	out := "firewall.denyOut"
	if f.Outbound == nil {
		out = "firewall.allowOut"
	}
	return []ruleSection{
		{"firewall.inbound", "firewall.denyIn", f.Inbound},
		{"firewall.outbound", out, f.Outbound},
		{"firewall.forward", "firewall.denyForward", f.Forward},
	}
}

func (s ruleSection) replace(f firewall.Config, rules []firewall.Rule) firewall.Config {
	switch s.key {
	case "firewall.inbound":
		f.Inbound = rules
	case "firewall.outbound":
		f.Outbound = rules
	case "firewall.forward":
		f.Forward = rules
	}
	return f
}

func (c *client) firewall(rec profile.Record) {
	draft := rec
	body := container.NewVBox()
	e := c.edit(c.T("network.firewall"), body)
	changed := e.bindDraft(rec, &draft)
	outboundDraft := []firewall.Rule{}
	var render func()
	update := func(f firewall.Config) {
		e.undo.Hide()
		if f.Equal(draft.Base.Firewall) {
			draft.Restore(profile.Firewall)
		} else {
			draft.Profile.Firewall = &f
		}
		render()
	}
	render = func() {
		body.RemoveAll()
		f := draft.Firewall()
		if draft.Profile.Firewall != nil && !draft.Base.Firewall.Equal(firewall.Config{}) {
			body.Add(e.restoreButton(&draft, profile.Firewall, func() {
				outboundDraft = []firewall.Rule{}
				render()
			}))
		}
		if !f.Equal(firewall.Config{}) {
			body.Add(widget.NewButton(c.T("firewall.defaults"), func() {
				outboundDraft = []firewall.Rule{}
				update(firewall.Config{})
			}))
		}
		for _, section := range firewallSections(f) {
			body.Add(pad(0, 4, heading(c.T(section.key))))
			if section.key == "firewall.outbound" {
				allow := widget.NewCheck(c.T("firewall.allowOut"), nil)
				allow.SetChecked(f.Outbound == nil)
				allow.OnChanged = func(on bool) {
					if on {
						outboundDraft, f.Outbound = f.Outbound, nil
					} else {
						f.Outbound = outboundDraft
					}
					update(f)
				}
				body.Add(allow)
				if allow.Checked {
					continue
				}
			}
			if len(section.rules) == 0 {
				body.Add(bodyText(c.T(section.empty)))
			}
			set := func(items []firewall.Rule) { update(section.replace(f, items)) }
			edit := func(index int) { c.editRule(draft, section, index, update) }
			body.Add(editableRows(e, section.rules, c.ruleSummary, edit, set))
			body.Add(action(c.T("firewall.add"), theme.ContentAddIcon(), func() { edit(-1) }))
		}
		changed()
	}
	render()
	e.submit.OnTapped = func() {
		e.checkWarnings(c.firewallWarnings(rec.Firewall(), draft.Firewall()), func() { e.saveDraft(draft) })
	}
}

func (c *client) editRule(rec profile.Record, section ruleSection, index int, apply func(firewall.Config)) {
	var rule firewall.Rule
	if index >= 0 {
		rule = section.rules[index]
	}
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
	localTitle := c.T("firewall.localIP")
	local.ip.SetPlaceHolder(c.T("firewall.primary"))
	var direction *widget.Select
	if section.key == "firewall.forward" {
		direction = widget.NewSelect([]string{c.T("firewall.toLAN"), c.T("firewall.toMesh")}, nil)
		localTitle = c.T("firewall.downstream")
		local.any.SetText(c.T("firewall.anyDownstream"))
		local.ip.SetPlaceHolder(localTitle)
		direction.SetSelectedIndex(0)
		if rule.Direction == firewall.ForwardOut {
			direction.SetSelectedIndex(1)
		}
	}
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
		bodyText(localTitle), local.any, local.row,
	)
	controls := []fyne.CanvasObject{protocol, ports, first, last, all, peer, groups, remote.any, remote.ip, remote.bits, local.any, local.ip, local.bits}
	if direction != nil {
		body = container.NewVBox(direction, body)
		controls = append(controls, direction)
	}
	e := c.edit(c.T(section.key), body)
	e.watch(controls...)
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
		if direction != nil {
			r.Direction = firewall.ForwardIn
			if direction.SelectedIndex() == 1 {
				r.Direction = firewall.ForwardOut
			}
		}
		cfg := section.replace(rec.Firewall(), replaceItem(section.rules, index, r))
		if _, err := firewall.Compile(cfg); err != nil {
			groups.reset(r.Groups)
			e.fail(c.Explain(err))
			return
		}
		e.checkWarnings(warnings, func() { c.popPages(e.parent); apply(cfg) })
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
	for _, section := range firewallSections(rec.Firewall()) {
		for _, rule := range section.rules {
			known = append(known, rule.Groups...)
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
