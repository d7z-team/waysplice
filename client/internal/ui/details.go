package ui

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/client/internal/platform"
	"gopkg.d7z.net/waysplice/client/internal/profile"
	"gopkg.d7z.net/waysplice/firewall"
	"gopkg.d7z.net/waysplice/service/localapi"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
)

func addressLines[T fmt.Stringer](values []T) string {
	parts := make([]string, len(values))
	for i, v := range values {
		parts[i] = v.String()
	}
	return strings.Join(parts, "\n")
}

func (c *client) identityFields(rec profile.Record) *fyne.Container {
	info := rec.Info
	expiry := func(t time.Time) *widget.Label {
		label := monoText(t.Local().Format(time.DateTime))
		label.Wrapping = fyne.TextWrapWord
		return label
	}
	view := container.NewVBox(
		kvRow(c.T("network.title"), bodyText(info.Member.Network)),
		kvRow("IPv4", monoText(info.Member.IPv4.String())),
		kvRow("IPv6", monoText(info.Member.IPv6.String())),
		kvRow(c.T("identity.groups"), bodyText(cmp.Or(strings.Join(info.Member.Groups, " · "), c.T("label.none")))),
		kvRow(c.T("identity.nodeExpiry"), expiry(info.NodeExpires)),
		kvRow(c.T("identity.grantExpiry"), expiry(info.GrantExpires)),
		kvRow(c.T("identity.peers"), monoText(cmp.Or(strings.Join(info.Entrypoints, "\n"), c.T("identity.passive")))),
	)
	if info.Relay {
		view.Add(kvRow(c.T("identity.relay"), bodyText(c.T("identity.relayAllowed"))))
	}
	if len(info.AnycastIPs) > 0 {
		view.Add(kvRow(c.T("identity.anycast"), monoText(addressLines(info.AnycastIPs))))
	}
	if len(info.Member.RoutedPrefixes) > 0 {
		view.Add(kvRow(c.T("identity.prefixes"), monoText(addressLines(info.Member.RoutedPrefixes))))
	}
	return view
}

func (c *client) fingerprint(label, digest string) fyne.CanvasObject {
	copyValue := c.newCopyButton("", func() string { return digest })
	value := monoText(digest)
	if len(digest) == 64 {
		value.Wrapping = fyne.TextWrapWord
		value.SetText(fmt.Sprintf("%s %s\n%s %s", digest[:16], digest[16:32], digest[32:48], digest[48:]))
	}
	return container.NewVBox(container.NewBorder(nil, nil, nil, copyValue, widget.NewLabel(label+" SHA-256")), value)
}

func (c *client) identityDetails(rec profile.Record) {
	info := rec.Info
	view := c.identityFields(rec)
	ids := container.NewVBox(
		c.fingerprint(c.T("identity.root"), info.Root), c.fingerprint(c.T("identity.cluster"), info.Cluster),
		widget.NewLabel(c.T("identity.node")), monoText(info.Member.ID.String()),
	)
	view.Add(widget.NewAccordion(widget.NewAccordionItem(c.T("identity.fingerprints"), ids)))
	var d *dialog.CustomDialog
	replaceBtn := widget.NewButtonWithIcon(c.T("action.replace"), theme.FolderOpenIcon(), func() {
		d.Hide()
		c.importFile(&rec)
	})
	view.Add(pad(0, 4, replaceBtn))
	d = c.details(c.T("network.identity"), view)
}

func (c *client) routeListView(rec profile.Record) fyne.CanvasObject {
	gateways := make(map[netip.Prefix]string, len(rec.Info.Imports))
	for _, route := range rec.Info.Imports {
		name := c.T("route.auto")
		if route.Via.IsValid() {
			name = c.T("route.via", route.Via.String())
		}
		gateways[route.Prefix] = name
	}
	box := container.NewVBox()
	for _, p := range rec.Info.Routes {
		box.Add(monoText(p.String() + "  ·  " + cmp.Or(gateways[p], c.T("network.title"))))
	}
	for _, p := range rec.Info.Advertise {
		box.Add(monoText(p.String() + "  ·  " + c.T("route.advertised")))
	}
	if len(box.Objects) == 0 {
		box.Add(bodyText(c.T("route.empty")))
	}
	return box
}

func (c *client) firewall(rec profile.Record) {
	f := rec.Info.Firewall
	if f == nil {
		c.details(c.T("network.firewall"), bodyText(c.T("firewall.off")))
		return
	}
	view := container.NewVBox(bodyText(c.T("firewall.policy")))
	for _, direction := range []struct {
		name  string
		rules []firewall.Rule
	}{{c.T("firewall.inbound"), f.Inbound}, {c.T("firewall.outbound"), f.Outbound}} {
		view.Add(pad(0, 4, heading(direction.name)))
		if len(direction.rules) == 0 {
			view.Add(bodyText(c.T("firewall.empty")))
			continue
		}
		for _, rule := range direction.rules {
			proto := strings.ToUpper(rule.Proto)
			if proto == "" || proto == "ANY" {
				proto = c.T("firewall.any")
			}
			if rule.Port != "" && rule.Port != "any" {
				proto += "  ·  " + c.T("firewall.port", rule.Port)
			}
			ruleBox := container.NewVBox(bodyText(proto))
			if len(rule.Groups) > 0 {
				ruleBox.Add(bodyText(c.T("firewall.groups", strings.Join(rule.Groups, " · "))))
			}
			if rule.CIDR != "" {
				ruleBox.Add(monoText(c.T("firewall.remote", rule.CIDR)))
			}
			if rule.LocalCIDR != "" {
				ruleBox.Add(monoText(c.T("firewall.local", rule.LocalCIDR)))
			}
			if rule.Peer != "" && rule.Peer != "any" {
				ruleBox.Add(widget.NewAccordion(widget.NewAccordionItem(c.T("firewall.peer"), monoText(rule.Peer))))
			}
			view.Add(card(panel, ruleBox))
		}
	}
	c.details(c.T("network.firewall"), view)
}

func formatRTT(rtt time.Duration) string {
	if rtt <= 0 {
		return "-"
	}
	if rtt < time.Millisecond {
		return "<1ms"
	}
	return rtt.Round(time.Millisecond).String()
}

func (c *client) pathSummary(p waysplice.PathStatus) string {
	kind := c.T("paths.direct", strings.ToUpper(p.Transport))
	if p.Transport == "relay" {
		kind = c.T("count.hops", max(0, len(p.Circuit)-2))
	}
	return fmt.Sprintf("%s  ·  %s  ·  %s", p.Addresses.IPv4, kind, formatRTT(p.RTT))
}

func (c *client) paths(id string) {
	if c.activeID != id {
		c.details(c.T("network.paths"), bodyText(c.T("paths.connect")))
		return
	}
	type pathRow struct {
		card           *themedCard
		title, details *widget.Label
	}
	rows := make(map[string]pathRow)
	view := container.NewVBox()
	render := func() {
		paths := c.update.Result.Paths
		if c.activeID != id || len(paths) == 0 {
			view.Objects = []fyne.CanvasObject{bodyText(c.T("paths.empty"))}
			clear(rows)
			view.Refresh()
			return
		}
		// Keep expanded identifiers, text selection and scroll position across polls.
		previous := rows
		rows = make(map[string]pathRow, len(paths))
		objects := make([]fyne.CanvasObject, 0, len(paths))
		addresses := make(map[waysplice.PeerID]netip.Addr, len(paths))
		for _, p := range paths {
			addresses[p.Peer] = p.Addresses.IPv4
		}
		for _, p := range paths {
			var hops, ids []string
			for i, peer := range p.Circuit {
				if i == 0 || i == len(p.Circuit)-1 {
					continue
				}
				name := c.T("paths.relay", i)
				if addr := addresses[peer]; addr.IsValid() {
					name = addr.String()
				}
				hops = append(hops, name)
				ids = append(ids, name+"  "+peer.String())
			}
			details := c.T("paths.details", p.Addresses.IPv6, p.AuthorizedUntil.Local().Format(time.DateTime), cmp.Or(strings.Join(p.Groups, " · "), c.T("label.none")))
			if len(hops) > 0 {
				details += "\n" + c.T("route.via", strings.Join(hops, " → "))
			} else if p.Endpoint.IsValid() {
				details += "\n" + c.T("paths.endpoint", p.Endpoint.String())
			}
			ids = append(ids, c.T("paths.node", p.Peer.String()), c.T("paths.cert", p.NodeSerial), c.T("paths.grant", p.GrantSerial))
			titleText := c.pathSummary(p)
			if p.Active {
				titleText = c.T("paths.preferred", titleText)
			}
			idText := strings.Join(ids, "\n")
			key := p.Transport + p.Endpoint.String() + idText
			row, ok := previous[key]
			if !ok {
				row.title = bodyText(titleText)
				row.title.TextStyle.Bold = true
				row.details = bodyText(details)
				identifiers := widget.NewAccordion(widget.NewAccordionItem(c.T("paths.ids"), monoText(idText)))
				row.card = card(panel, container.NewVBox(row.title, row.details, identifiers))
			} else {
				if row.title.Text != titleText {
					row.title.SetText(titleText)
				}
				if row.details.Text != details {
					row.details.SetText(details)
				}
			}
			rows[key] = row
			objects = append(objects, row.card)
		}
		if !slices.Equal(objects, view.Objects) {
			view.Objects = objects
			view.Refresh()
		}
	}
	unsubscribe := c.subscribe(render)
	d := c.details(c.T("network.paths"), view)
	d.SetOnClosed(unsubscribe)
}

func (c *client) translateLabel(v string) string {
	key := "label." + strings.ReplaceAll(v, " ", "_")
	if text := c.T(key); text != key {
		return text
	}
	return v
}

func (c *client) destinationText(d *localapi.Destination) string {
	kind := c.T("kind." + d.Kind)
	if kind == "kind."+d.Kind {
		kind = d.Kind
	}
	lines := []string{d.IP.String() + "  ·  " + kind}
	if d.Route != nil {
		lines = append(lines, c.T("lookup.route", d.Route.Prefix.String()))
		if d.Route.Via.IsValid() {
			lines = append(lines, c.T("lookup.gateway", d.Route.Via.String()))
		}
		if d.Gateway == nil {
			lines = append(lines, c.T("lookup.waiting"))
		}
	} else if d.Kind == "downstream" {
		lines = append(lines, c.T("lookup.unmatched"))
	}
	if p := d.PathPolicy; p != nil {
		lines = append(lines, c.T("lookup.policy", c.translateLabel(cmp.Or(p.Effective, p.Configured))))
	}
	if d.Path != nil {
		lines = append(lines, c.T("lookup.path", c.pathSummary(*d.Path)))
	} else {
		lines = append(lines, c.T("lookup.none"))
	}
	for _, o := range d.Observations {
		lines = append(lines, fmt.Sprintf("%s  ·  %s  ·  %s  ·  %s",
			o.Addresses.IPv4, c.translateLabel(o.Source), c.translateLabel(o.Decision), o.LastSeen.Local().Format(time.DateTime)))
	}
	return strings.Join(lines, "\n")
}

func (c *client) lookup(id string) {
	input := widget.NewEntry()
	input.SetPlaceHolder(c.T("lookup.placeholder"))
	result := monoText(c.T("lookup.hint"))
	queryButton := widget.NewButton(c.T("lookup.query"), nil)
	scroll := container.NewVScroll(container.NewVBox(container.NewBorder(nil, nil, nil, queryButton, input), result))
	d := dialog.NewCustom(c.T("network.lookup"), c.T("action.close"), scroll, c.window)
	var query uint64
	queryButton.OnTapped = func() {
		query++
		current := query
		if c.activeID != id || c.cancel == nil {
			result.SetText(c.T("error.ended"))
			return
		}
		ip, err := netip.ParseAddr(strings.TrimSpace(input.Text))
		if err != nil || ip.Zone() != "" || ip.Is4In6() {
			result.SetText(c.T("lookup.invalid"))
			return
		}
		result.SetText(c.T("lookup.busy"))
		c.send(platform.Request{IP: ip}, func(r platform.Result, err error) {
			if query != current || c.activeID != id {
				return
			}
			defer c.fitDialog(d, scroll)
			if err != nil {
				result.SetText(c.T("error.lookup") + "\n" + c.Explain(err))
				return
			}
			if r.Snapshot.Destination == nil {
				result.SetText(c.T("state.recovering"))
				return
			}
			result.SetText(c.destinationText(r.Snapshot.Destination))
		})
	}
	input.OnChanged = func(string) { query++; result.SetText("") }
	input.OnSubmitted = func(string) { queryButton.OnTapped() }
	unsubscribe := c.subscribe(func() {
		if c.activeID != id || c.update.State == platform.Stopping {
			query++
			input.Disable()
			queryButton.Disable()
			result.SetText(c.T("error.ended"))
		}
	})
	d.SetOnClosed(func() { query++; unsubscribe() })
	c.fitDialog(d, scroll)
	c.showDialog(d)
	c.window.Canvas().Focus(input)
}

func (c *client) diagnostics(rec profile.Record) {
	summary := monoText("")
	lastError := bodyText("")
	lastError.Importance = widget.DangerImportance
	evidence, events := bodyText(""), monoText("")
	summary.Wrapping, events.Wrapping = fyne.TextWrapWord, fyne.TextWrapWord
	checks := card(panel, container.NewVBox(widget.NewLabelWithStyle(c.T("diagnostics.revocation"), fyne.TextAlignLeading, fyne.TextStyle{Bold: true}), evidence))
	logs := card(panel, container.NewVBox(widget.NewLabelWithStyle(c.T("diagnostics.events"), fyne.TextAlignLeading, fyne.TextStyle{Bold: true}), events))
	logs.Hide()
	var snapshot localapi.Snapshot
	var history []event
	var active bool
	unsubscribe := c.subscribe(func() {
		if c.activeID != rec.ID && c.eventsID != rec.ID {
			return
		}
		active = c.activeID == rec.ID
		snapshot = c.update.Result.Snapshot
		report := c.T("error.ended")
		if active {
			t := snapshot.Traffic
			report = c.T("diagnostics.summary",
				formatBytes(t.SentBytes), formatBytes(t.ReceivedBytes),
				snapshot.DirectPaths, snapshot.RelayPaths, snapshot.Node.DialFailures, snapshot.Node.RejectedInboundHandshakes,
				t.FirewallInbound, t.FirewallOutbound)
		}
		if report != summary.Text {
			summary.SetText(report)
		}
		if msg := cmp.Or(c.Explain(c.failure), snapshot.Node.LastError); msg != "" {
			lastError.SetText(c.T("diagnostics.error", msg))
			lastError.Show()
		} else {
			lastError.Hide()
		}
		var status []string
		for _, e := range snapshot.Evidence {
			line := e.Protocol + "  ·  " + c.translateLabel(e.State)
			if !e.NextUpdate.IsZero() {
				line += "  ·  " + c.T("diagnostics.next", e.NextUpdate.Local().Format(time.DateTime))
			}
			if e.LastError != "" {
				line += "\n" + e.LastError
			}
			status = append(status, line)
		}
		if len(status) > 0 {
			evidence.SetText(strings.Join(status, "\n"))
			checks.Show()
		} else {
			checks.Hide()
		}
		if slices.Equal(history, c.events) {
			return
		}
		history = c.events
		if len(history) == 0 {
			logs.Hide()
			return
		}
		reversed := make([]string, len(history))
		for i, e := range history {
			reversed[len(history)-1-i] = e.Time.Local().Format(time.DateTime) + "  " + c.stateText(e.State)
		}
		events.SetText(strings.Join(reversed, "\n"))
		logs.Show()
	})
	exportLog := func() string {
		var log strings.Builder
		if active {
			t := snapshot.Traffic
			fmt.Fprintf(&log, "sent_bytes=%d received_bytes=%d\ndirect_paths=%d relay_paths=%d\n", t.SentBytes, t.ReceivedBytes, snapshot.DirectPaths, snapshot.RelayPaths)
			fmt.Fprintf(&log, "dial_failures=%d rejected_handshakes=%d\nfirewall_in=%d firewall_out=%d\n", snapshot.Node.DialFailures, snapshot.Node.RejectedInboundHandshakes, t.FirewallInbound, t.FirewallOutbound)
		}
		for _, e := range history {
			fmt.Fprintf(&log, "%s  %s\n", e.Time.UTC().Format(time.RFC3339), e.State)
		}
		return log.String()
	}
	view := container.NewVBox(card(panel, container.NewVBox(summary, lastError)), checks, logs,
		c.copyAndExport(c.T("diagnostics.copy"), c.T("diagnostics.export"), sanitizeFilename(rec.Name)+".log", exportLog))
	d := c.details(c.T("network.diagnostics"), view)
	d.SetOnClosed(unsubscribe)
}
