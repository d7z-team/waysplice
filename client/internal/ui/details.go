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
	"gopkg.d7z.net/waysplice/client/internal/workspace"
	"gopkg.d7z.net/waysplice/service"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
)

func addressStrings[T fmt.Stringer](values []T) []string {
	parts := make([]string, len(values))
	for i, v := range values {
		parts[i] = v.String()
	}
	return parts
}

func addressLines[T fmt.Stringer](values []T) string {
	return strings.Join(addressStrings(values), "\n")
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
	)
	if info.Member.TopologyRead {
		view.Add(bodyText(c.T("topology.allow")))
	}
	if len(info.Member.AnycastIPs) > 0 {
		view.Add(kvRow(c.T("identity.allowedVIP"), monoText(addressLines(info.Member.AnycastIPs))))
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
	return container.NewVBox(container.NewBorder(nil, nil, nil, copyValue, centerY(bodyText(label+" SHA-256"))), value)
}

func (c *client) identityDetails(rec profile.Record) {
	info := rec.Info
	fields := c.identityFields(rec)
	view := container.NewVBox(fields)
	ids := container.NewVBox(
		c.fingerprint(c.T("identity.root"), info.Root), c.fingerprint(c.T("identity.cluster"), info.Cluster),
		widget.NewLabel(c.T("identity.node")), monoText(info.Member.ID.String()),
	)
	view.Add(widget.NewAccordion(widget.NewAccordionItem(c.T("identity.fingerprints"), ids)))
	view.Add(action(c.T("deny.title"), theme.AccountIcon(), func() { c.denyPeers(rec, waysplice.PeerID{}) }))
	view.Add(action(c.T("deny.certificates"), theme.CancelIcon(), func() { c.denyCertificates(rec) }))
	view.Add(action(c.T("action.update"), theme.FolderOpenIcon(), func() { c.importConfig(&rec, true) }))
	view.Add(action(c.T("action.replace"), theme.FolderOpenIcon(), func() { c.importConfig(&rec, false) }))
	view.Add(c.publicYAML(c.T("identity.certificates"), workspace.PortableName(rec.Name)+"-certs", func() ([]byte, error) {
		p := service.Profile{Root: rec.Profile.Root, Node: rec.Profile.Node, Grant: rec.Profile.Grant}
		return p.ExportSigned()
	}))
	e := c.openPage(c.T("network.identity"), container.NewVBox(card(panel, view)), false)
	e.onSaved = func(next profile.Record) {
		rec = next
		fields.Objects = c.identityFields(rec).Objects
		fields.Refresh()
	}
}

func (c *client) pathTitle(p *waysplice.PathStatus, showAddress bool) string {
	var kind string
	if p.Transport == "relay" {
		kind = c.T("count.hops", max(0, len(p.Circuit)-2))
	} else {
		kind = c.T("paths.direct", strings.TrimSpace(strings.ToUpper(p.Transport)+" "+p.UnderlayFamily()))
	}
	kind += "  ·  " + c.pathDirection(p.Outgoing)
	if p.Preference != "" {
		kind += "  ·  " + c.translateLabel(p.Preference+" preference")
	}
	rtt := "-"
	if p.RTT >= time.Millisecond {
		rtt = p.RTT.Round(time.Millisecond).String()
	} else if p.RTT > 0 {
		rtt = "<1ms"
	}
	title := kind + "  ·  " + rtt
	if showAddress {
		title = p.Addresses.IPv4.String() + "  ·  " + title
	}
	if p.Degraded {
		title += "  ·  " + c.T("paths.degraded")
	}
	return c.pathRole(title, p.Active, p.Sending)
}

func (c *client) pathDirection(outgoing bool) string {
	if outgoing {
		return c.T("paths.outgoing")
	}
	return c.T("paths.incoming")
}

func (c *client) pathRole(title string, active, sending bool) string {
	switch {
	case active:
		return c.T("paths.preferred", title)
	case sending:
		return c.T("paths.sending", title)
	default:
		return c.T("paths.standby", title)
	}
}

func (c *client) pathTraffic(p *waysplice.PathStatus) string {
	if !p.Sending && p.PathQueued == 0 && p.SendBytesPerSecond == 0 && p.ReceiveBytesPerSecond == 0 && p.DeliveryBytesPerSecond == 0 {
		return ""
	}
	return "\n" + c.T("paths.traffic", formatBytes(p.SendBytesPerSecond), formatBytes(p.ReceiveBytesPerSecond), formatBytes(p.DeliveryBytesPerSecond), p.PathQueued)
}

func (c *client) lastSwitch(p *waysplice.PathStatus) string {
	if p.LastSwitch.IsZero() {
		return ""
	}
	return c.T("paths.lastSwitch", p.LastSwitch.Local().Format(time.DateTime), c.translateLabel(p.SwitchReason))
}

type pathRow struct {
	path                   waysplice.PathStatus
	card                   *themedCard
	title, details, health *widget.Label
	ids                    *fyne.Container
	route                  string
}

func (r *pathRow) matches(p *waysplice.PathStatus) bool {
	return r.path.Transport == p.Transport && r.path.Peer == p.Peer && r.path.Outgoing == p.Outgoing &&
		r.path.Endpoint == p.Endpoint && slices.Equal(r.path.Circuit, p.Circuit)
}

func (c *client) newPathRow(id string) *pathRow {
	r := &pathRow{title: bodyText(""), details: bodyText(""), health: bodyText(""), ids: container.NewVBox()}
	r.title.TextStyle.Bold = true
	queries := container.NewHBox(
		action("IPv4", theme.SearchIcon(), func() { c.lookup(id, r.path.Addresses.IPv4) }),
		action("IPv6", theme.SearchIcon(), func() { c.lookup(id, r.path.Addresses.IPv6) }),
	)
	more := widget.NewAccordion(
		widget.NewAccordionItem(c.T("action.details"), container.NewVBox(r.health, r.details)),
		widget.NewAccordionItem(c.T("paths.ids"), container.NewVBox(r.ids, action(c.T("deny.add"), theme.CancelIcon(), func() {
			if rec, _, ok := c.recordByID(id); ok {
				c.denyPeers(rec, r.path.Peer)
			}
		}))),
	)
	r.card = card(panel, container.NewVBox(r.title, queries, more))
	return r
}

func pathAddresses(paths []waysplice.PathStatus, ip netip.Addr) map[waysplice.PeerID]netip.Addr {
	addresses := make(map[waysplice.PeerID]netip.Addr, len(paths))
	for i := range paths {
		p := &paths[i]
		addresses[p.Peer] = p.Addresses.ForIP(ip)
	}
	return addresses
}

func (c *client) pathRoute(p *waysplice.PathStatus, ip netip.Addr, addresses map[waysplice.PeerID]netip.Addr) (string, []string) {
	if p.Endpoint.IsValid() {
		return c.T("paths.endpoint", p.Endpoint.String()), nil
	}
	if len(p.Circuit) < 3 {
		return "", nil
	}
	if addresses == nil && len(p.Circuit) > 3 {
		addresses = pathAddresses(c.update.Result.Paths, ip)
	}
	hops := make([]string, 0, len(p.Circuit)-2)
	for i := 1; i < len(p.Circuit)-1; i++ {
		addr := addresses[p.Circuit[i]]
		if i == 1 && p.FirstHop != nil {
			addr = p.FirstHop.Addresses.ForIP(ip)
		}
		var name string
		if addr.IsValid() {
			name = addr.String()
		} else {
			name = c.T("paths.relay", i)
		}
		hops = append(hops, name)
	}
	route := c.T("route.via", strings.Join(hops, " → "))
	if first := p.FirstHop; first != nil && first.Endpoint.IsValid() {
		route += "\n" + c.T("paths.firstHop", strings.ToUpper(first.Transport)+" "+p.UnderlayFamily()+"  "+first.Endpoint.String())
	}
	return route, hops
}

func relayIDs(p *waysplice.PathStatus, hops []string) []fyne.CanvasObject {
	var ids []fyne.CanvasObject
	for i, name := range hops {
		ids = append(ids, kvRow(name, monoText(p.Circuit[i+1].String())))
	}
	return ids
}

// A newly discovered peer can supply the address of a relay in another row.
func (c *client) pathRows(id string, paths []waysplice.PathStatus, previous []*pathRow) []*pathRow {
	byPeer := make(map[waysplice.PeerID][]*pathRow, len(previous))
	for _, row := range previous {
		peer := row.path.Peer
		byPeer[peer] = append(byPeer[peer], row)
	}
	addresses := pathAddresses(paths, netip.Addr{})
	rows := make([]*pathRow, len(paths))
	for i := range paths {
		p := &paths[i]
		candidates := byPeer[p.Peer]
		j := slices.IndexFunc(candidates, func(row *pathRow) bool { return row.matches(p) })
		if j < 0 {
			rows[i] = c.newPathRow(id)
		} else {
			rows[i] = candidates[j]
			byPeer[p.Peer] = slices.Delete(candidates, j, j+1)
		}
		row := rows[i]
		route, hops := c.pathRoute(p, netip.Addr{}, addresses)
		groups := cmp.Or(strings.Join(p.Groups, " · "), c.T("label.none"))
		details := c.T("paths.details", p.Addresses.IPv6, p.AuthorizedUntil.Local().Format(time.DateTime), groups)
		if route != "" {
			details += "\n" + route
		}
		if change := c.lastSwitch(p); change != "" {
			details += "\n" + change
		}
		setLabelText(row.details, details)
		if j >= 0 && row.route == route && row.path.NodeSerial == p.NodeSerial && row.path.GrantSerial == p.GrantSerial {
			continue
		}
		row.route = route
		row.ids.Objects = append(relayIDs(p, hops),
			kvRow(c.T("paths.node"), monoText(p.Peer.String())),
			kvRow(c.T("paths.cert"), monoText(p.NodeSerial)),
			kvRow(c.T("paths.grant"), monoText(p.GrantSerial)),
		)
		row.ids.Refresh()
	}
	return rows
}

func (c *client) paths(id string) {
	rec, _, _ := c.recordByID(id)
	actions := c.pathActions(rec)
	topology := widget.NewButtonWithIcon(c.T("topology.title"), theme.GridIcon(), func() { c.topology(id) })
	topology.Hide()
	status := bodyText("")
	status.Hide()
	guidance := bodyText("")
	view := container.NewVBox()
	e := c.openPage(c.T("network.paths"), container.NewVBox(card(panel, actions), topology, status, guidance, view), false)
	e.onSaved = func(next profile.Record) {
		rec = next
		actions.Objects = c.pathActions(rec).Objects
		actions.Refresh()
		e.scroll.Refresh()
	}
	var rows []*pathRow
	c.subscribe(func() {
		paths := c.update.Result.Paths
		snapshot := c.update.Result.Snapshot
		if c.canQueryTopology(id) {
			topology.Show()
		} else {
			topology.Hide()
		}
		var state string
		if id == c.activeID && snapshot.Node.Started {
			listeners := endpointLines(snapshot.Listeners)
			if listeners == "" {
				listeners = c.T("listen.outbound")
			}
			state = c.T("listen.bound") + "\n" + listeners
			if upstream := peerIDText(snapshot.Node.UpstreamPeer); upstream != "" {
				state += "\n" + c.T("paths.upstream") + "\n" + upstream
			}
			state += "\n" + c.T("paths.advertised") + "\n" + cmp.Or(endpointLines(snapshot.Advertised), c.T("label.none"))
			if len(snapshot.Node.ListenerErrors) > 0 {
				_, issues := c.diagnosticIssues(&sessionHistory{snapshot: snapshot})
				state += "\n" + issues
			}
			if snapshot.Relay.Enabled {
				state += "\n" + c.T("relay.circuits", snapshot.Relay.TransitCircuits)
			}
		} else if c.history.networkID == id && c.history.failure != nil {
			state = c.Explain(c.history.failure)
		}
		if status.Text != state {
			status.SetText(state)
			if state == "" {
				status.Hide()
			} else {
				status.Show()
			}
			e.scroll.Refresh()
		}
		if c.activeID != id {
			paths = nil
		}
		var message string
		if c.activeID == id && (c.update.State == platform.Waiting || c.update.State == platform.Recovering) {
			message = c.T("paths.check")
			if len(rec.Info.Entrypoints) == 0 {
				message = c.entryHint(rec)
			}
			if c.vpnAffectsTraffic(rec) {
				message = c.T("paths.vpn") + "\n" + message
			}
		} else if len(paths) == 0 {
			message = c.T("paths.empty")
		}
		if message == "" {
			guidance.Hide()
		} else {
			setLabelText(guidance, message)
			guidance.Show()
		}

		// Most polls change only latency or counters. Keep the expanded widgets intact.
		sameDetails := slices.EqualFunc(rows, paths, func(row *pathRow, p waysplice.PathStatus) bool {
			old := &row.path
			if old.FirstHop != p.FirstHop && (old.FirstHop == nil || p.FirstHop == nil || *old.FirstHop != *p.FirstHop) {
				return false
			}
			return old.LastSwitch.Equal(p.LastSwitch) && old.SwitchReason == p.SwitchReason &&
				row.matches(&p) && old.Addresses == p.Addresses && old.AuthorizedUntil.Equal(p.AuthorizedUntil) &&
				old.NodeSerial == p.NodeSerial && old.GrantSerial == p.GrantSerial && slices.Equal(old.Groups, p.Groups)
		})
		if !sameDetails {
			rows = c.pathRows(id, paths, rows)
			objects := make([]fyne.CanvasObject, len(rows))
			for i, row := range rows {
				objects[i] = row.card
			}
			if !slices.Equal(objects, view.Objects) {
				view.Objects = objects
				view.Refresh()
			}
		}
		for i, row := range rows {
			p := &paths[i]
			old := &row.path
			if sameDetails && old.Active == p.Active && old.Sending == p.Sending && old.Degraded == p.Degraded &&
				old.Preference == p.Preference && old.ReceiveBytesPerSecond == p.ReceiveBytesPerSecond &&
				old.RTT == p.RTT && old.Jitter == p.Jitter && old.Failures == p.Failures &&
				old.PathQueued == p.PathQueued && old.SendBytesPerSecond == p.SendBytesPerSecond && old.DeliveryBytesPerSecond == p.DeliveryBytesPerSecond {
				continue
			}
			row.path = *p
			setLabelText(row.title, c.pathTitle(p, true))
			jitter := "-"
			if p.RTT > 0 {
				jitter = p.Jitter.Round(time.Microsecond).String()
			}
			setLabelText(row.health, c.T("paths.health", jitter, p.Failures)+c.pathTraffic(p))
		}
	})
}
