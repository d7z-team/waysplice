package ui

import (
	"cmp"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"gopkg.d7z.net/waysplice/client/internal/i18n"
	"gopkg.d7z.net/waysplice/client/internal/platform"
	"gopkg.d7z.net/waysplice/client/internal/profile"
	"gopkg.d7z.net/waysplice/client/internal/workspace"
	"gopkg.d7z.net/waysplice/service/localapi"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
)

func (c *client) translateLabel(v string) string {
	key := "label." + strings.ReplaceAll(v, " ", "_")
	if text := c.T(key); text != key {
		return text
	}
	return v
}

func (c *client) destinationView(d *localapi.Destination) fyne.CanvasObject {
	kind := c.T("kind." + d.Kind)
	var conclusion string
	switch {
	case d.Local:
		conclusion = c.T("lookup.local")
	case d.PathPolicy != nil && d.PathPolicy.Effective == "blocked":
		conclusion = c.T("lookup.blocked")
	case d.Kind == "anycast" && len(d.Candidates) == 0:
		conclusion = c.T("lookup.noInstances")
	case d.Kind == "downstream" && d.Route == nil:
		conclusion = c.T("lookup.unmatched")
	case d.Route != nil && d.Gateway == nil:
		conclusion = c.T("lookup.waiting")
	case len(d.Paths) == 0 && (d.Kind == "primary" || d.Kind == "downstream"):
		conclusion = c.T("lookup.none")
	}
	view := container.NewVBox()
	if conclusion != "" {
		title := bodyText(conclusion)
		title.TextStyle.Bold = true
		view.Add(title)
	}
	view.Add(kvRow(kind, monoText(d.IP.String())))
	view.Add(bodyText(c.T("lookup.sample", time.Now().Format(time.TimeOnly))))
	var ids []fyne.CanvasObject
	if d.Route != nil {
		view.Add(kvRow(c.T("lookup.route"), monoText(d.Route.Prefix.String())))
		if d.Route.Via.IsValid() {
			view.Add(kvRow(c.T("lookup.gateway"), monoText(d.Route.Via.String())))
		}
	}
	if d.Gateway != nil {
		ids = append(ids, kvRow(c.T("lookup.selected"), monoText(d.Gateway.String())))
		if addr := d.GatewayAddress(); addr.IsValid() && (d.Route == nil || !d.Route.Via.IsValid()) {
			view.Add(kvRow(c.T("lookup.selected"), monoText(addr.String())))
		}
	}
	if d.Owner != nil {
		ids = append(ids, kvRow(c.T("paths.node"), monoText(d.Owner.String())))
	}
	if policy := d.PathPolicy; policy != nil {
		mode := c.translateLabel(policy.Configured)
		if policy.Effective != "" && policy.Configured != policy.Effective {
			mode += " → " + c.translateLabel(policy.Effective)
		}
		view.Add(kvRow(c.T("lookup.pathPolicy"), bodyText(mode)))
	}
	for i := range d.Paths {
		row := &d.Paths[i]
		p := &row.PathStatus
		if d.Kind != "primary" && (i == 0 || p.Peer != d.Paths[i-1].Peer) {
			view.Add(heading(p.Addresses.ForIP(d.IP).String()))
		}
		use := "lookup.eligible"
		switch {
		case !row.Eligible:
			use = "lookup.ineligible"
		case row.Selected:
			use = "lookup.target"
		case row.Candidate:
			use = "lookup.candidate"
		}
		line := c.pathTitle(p, false) + "  ·  " + c.T(use) + c.pathTraffic(p)
		if route, hops := c.pathRoute(p, d.IP, nil); route != "" {
			line += "\n" + route
			ids = append(ids, relayIDs(p, hops)...)
		}
		if change := c.lastSwitch(p); change != "" {
			line += "\n" + change
		}
		view.Add(bodyText(line))
	}
	if len(d.Observations) > 0 {
		observations := container.NewVBox()
		for _, o := range d.Observations {
			addr := o.Addresses.ForIP(d.IP)
			if o.RouteState != "" {
				value := addr.String()
				if o.RouteCost != 0 {
					value += "  ·  " + c.T("lookup.cost", o.RouteCost.Round(time.Microsecond).String())
				}
				view.Add(kvRow(c.T("lookup."+o.RouteState), monoText(value)))
			}
			line := fmt.Sprintf("%s  ·  %s  ·  %s", addr, c.translateLabel(o.Source), c.translateLabel(o.Decision))
			if !o.LastSeen.IsZero() {
				line += "\n" + o.LastSeen.Local().Format(time.DateTime)
			}
			if o.Endpoint.IsValid() {
				line += "\n" + strings.ToUpper(o.Transport) + "  " + o.Endpoint.String()
			}
			if len(o.Advertised) > 0 {
				line += "\n" + c.T("publish.title") + "\n" + endpointLines(o.Advertised)
			}
			observations.Add(bodyText(line))
		}
		view.Add(widget.NewAccordion(widget.NewAccordionItem(c.T("lookup.observations"), observations)))
	}
	if len(ids) > 0 {
		view.Add(widget.NewAccordion(widget.NewAccordionItem(c.T("paths.ids"), container.NewVBox(ids...))))
	}
	return card(panel, view)
}

func (c *client) lookup(id string, initial netip.Addr) {
	input := newFormEntry()
	input.SetPlaceHolder(c.T("lookup.placeholder"))
	query := widget.NewButton(c.T("lookup.query"), nil)
	query.Importance = widget.HighImportance
	result := container.NewVBox()
	state := bodyText("")
	state.Hide()
	form := container.NewBorder(nil, nil, nil, pad(2, 0, query), centerY(input))
	e := c.openPage(c.T("network.lookup"), container.NewVBox(form, state, result), false)
	var generation uint64
	var session chan platform.Command
	input.OnChanged = func(string) {
		generation++
		result.RemoveAll()
		state.Hide()
	}
	query.OnTapped = func() {
		if query.Disabled() {
			return
		}
		generation++
		current := generation
		result.RemoveAll()
		state.Show()
		ip, ok := parseIP(input.Text)
		if !ok {
			state.SetText(c.T("lookup.invalid"))
			return
		}
		state.SetText(c.T("lookup.busy"))
		c.send(platform.Request{IP: ip}, func(r platform.Result, err error) {
			if c.page != e || generation != current || c.activeID != id {
				return
			}
			switch {
			case err != nil:
				state.SetText(c.T("error.lookup") + " · " + c.Explain(err))
			case r.Destination == nil:
				state.SetText(c.T("state.recovering"))
			default:
				state.Hide()
				result.Add(c.destinationView(r.Destination))
			}
		})
	}
	input.OnSubmitted = func(string) { query.OnTapped() }
	c.subscribe(func() {
		running := c.activeID == id && c.cancel != nil && c.update.Result.Snapshot.Node.Started && c.update.State != platform.Stopping
		if running && session == c.commands && session != nil || !running && query.Disabled() {
			return
		}
		generation++
		session = nil
		if running {
			session = c.commands
			query.Enable()
			input.Enable()
		} else {
			query.Disable()
			input.Disable()
		}
		if len(result.Objects) > 0 {
			state.SetText(c.T("lookup.previous"))
			state.Show()
		} else if !running {
			state.SetText(c.T("error.ended"))
			state.Show()
		} else {
			state.Hide()
		}
	})
	if initial.IsValid() && !query.Disabled() {
		input.SetText(initial.String())
		query.OnTapped()
	} else if !input.Disabled() {
		c.window.Canvas().Focus(input)
	}
}

type stateEvent struct {
	at    time.Time
	state platform.State
}

type sessionHistory struct {
	networkID string
	failure   error
	events    []stateEvent
	snapshot  localapi.Snapshot
	sampled   time.Time
}

func (h *sessionHistory) exportLog() string {
	snapshot := &h.snapshot
	var log strings.Builder
	if !h.sampled.IsZero() {
		fmt.Fprintf(&log, "snapshot=%s\n", h.sampled.UTC().Format(time.RFC3339))
	}
	if h.failure != nil {
		fmt.Fprintf(&log, "error=%s\n", cmp.Or(i18n.Describe(h.failure).Code, "session"))
	}
	if snapshot.Node.LastError != "" {
		log.WriteString("last_dial_failed=true\n")
	}
	if n := len(snapshot.Node.ListenerErrors); n > 0 {
		fmt.Fprintf(&log, "listener_errors=%d\n", n)
	}
	if snapshot.Node.Started {
		t := snapshot.Traffic
		fmt.Fprintf(&log, "sent_bytes=%d received_bytes=%d\ndirect_paths=%d relay_paths=%d\n", t.SentBytes, t.ReceivedBytes, snapshot.DirectPaths, snapshot.RelayPaths)
		fmt.Fprintf(&log, "peer_queue_drops=%d discovery_queue_drops=%d\n", t.PeerQueueDrops, t.DiscoveryQueueDrops)
		fmt.Fprintf(&log, "dial_failures=%d rejected_handshakes=%d\n", snapshot.Node.DialFailures, snapshot.Node.RejectedInboundHandshakes)
		fmt.Fprintf(&log, "rejected_capacity=%d rejected_peer_limit=%d\n", snapshot.Relay.RejectedCapacity, snapshot.Relay.RejectedPeerLimit)
		fmt.Fprintf(&log, "firewall_in=%d firewall_out=%d firewall_forward=%d\n", t.FirewallInbound, t.FirewallOutbound, t.FirewallForward)
	}
	for _, e := range h.events {
		fmt.Fprintf(&log, "%s  %s\n", e.at.UTC().Format(time.RFC3339), e.state)
	}
	return log.String()
}

func (c *client) failureSummary(err error) string {
	message := i18n.Describe(err)
	if message.Code == "" {
		return ""
	}
	message.Prefix, message.Suffix = "", ""
	return strings.Join(strings.Fields(c.Explain(message)), " ")
}

func (c *client) diagnosticIssues(h *sessionHistory) (string, string) {
	node := &h.snapshot.Node
	var summary string
	var issues []string
	if h.failure != nil {
		summary = cmp.Or(c.failureSummary(h.failure), c.stateText(platform.Failed))
		if full := c.Explain(h.failure); full != summary {
			issues = append(issues, full)
		}
	} else if len(node.ListenerErrors) > 0 {
		summary = c.T("diagnostics.listener")
	}
	for _, family := range slices.Sorted(maps.Keys(node.ListenerErrors)) {
		issues = append(issues, family+" · "+node.ListenerErrors[family])
	}
	if node.LastError != "" {
		issues = append(issues, c.T("diagnostics.error", node.LastError))
	}
	return summary, strings.Join(issues, "\n")
}

func (c *client) diagnostics(rec profile.Record) {
	session, problem, issueText := bodyText(""), bodyText(""), bodyText("")
	session.TextStyle.Bold = true
	problem.Importance = widget.DangerImportance
	issueText.Selectable = true
	details := widget.NewAccordion(widget.NewAccordionItem(c.T("action.details"), issueText))
	retry := action(c.T("action.retry"), theme.ViewRefreshIcon(), func() { c.connectRecord(rec) })
	paths := action(c.T("network.paths"), theme.ListIcon(), func() { c.paths(rec.ID) })
	identity := action(c.T("network.identity"), theme.AccountIcon(), func() { c.identityDetails(rec) })
	statusCard := card(panel, container.NewVBox(session, problem, retry, paths, identity, details))
	traffic := dynamicKVRow(c.T("diagnostics.traffic"))
	pathCounts := dynamicKVRow(c.T("diagnostics.paths"))
	capacity := dynamicKVRow(c.T("diagnostics.capacity"))
	failures := dynamicKVRow(c.T("diagnostics.failures"))
	denied := dynamicKVRow(c.T("diagnostics.dropped"))
	counters := card(panel, container.NewVBox(traffic.row, pathCounts.row, failures.row, capacity.row, denied.row))
	evidence, events := bodyText(""), bodyText("")
	checks := card(panel, container.NewVBox(widget.NewLabelWithStyle(c.T("diagnostics.revocation"), fyne.TextAlignLeading, fyne.TextStyle{Bold: true}), evidence))
	logs := widget.NewAccordion(widget.NewAccordionItem(c.T("diagnostics.events"), events))
	logs.Hide()
	showText := func(section fyne.CanvasObject, label *widget.Label, text string) {
		if text == "" {
			section.Hide()
			return
		}
		setLabelText(label, text)
		section.Show()
	}
	var shown sessionHistory
	view := container.NewVBox(statusCard, counters, checks, logs,
		c.copyAndExport(c.T("diagnostics.copy"), c.T("diagnostics.export"), workspace.PortableName(rec.Name)+".log", shown.exportLog))
	e := c.openPage(c.T("network.diagnostics"), view, false)
	e.onSaved = func(next profile.Record) { rec = next }
	c.subscribe(func() {
		active := c.activeID == rec.ID
		if !active && c.history.networkID != rec.ID {
			return
		}
		previous := shown.events
		shown = c.history
		snapshot := &shown.snapshot
		state := c.update.State
		if shown.failure != nil {
			state = platform.Failed
		} else if !active {
			state = platform.Idle
		}
		stamp := c.stateText(state)
		if snapshot.Node.Started {
			when := shown.sampled.Local().Format(time.DateTime)
			if active && c.update.Result.Snapshot.Node.Started {
				stamp += " · " + when
			} else {
				stamp = c.T("diagnostics.last", when)
			}
			t := snapshot.Traffic
			traffic.setText("↑ " + formatBytes(t.SentBytes) + "  ·  ↓ " + formatBytes(t.ReceivedBytes))
			summary := c.T("paths.summary", snapshot.DirectPaths, snapshot.RelayPaths)
			if upstream := peerIDText(snapshot.Node.UpstreamPeer); upstream != "" {
				summary += "\n" + c.T("paths.upstream") + "\n" + upstream
			}
			pathCounts.setText(summary)
			failures.setText(c.T("diagnostics.attempts", snapshot.Node.DialFailures, snapshot.Node.RejectedInboundHandshakes))
			capacity.setText(c.T("diagnostics.capacityCounts", snapshot.Relay.RejectedCapacity, snapshot.Relay.RejectedPeerLimit))
			denied.setText(c.T("firewall.summary", t.FirewallInbound, fmt.Sprint(t.FirewallOutbound), t.FirewallForward))
			counters.Show()
		} else {
			counters.Hide()
		}
		setLabelText(session, rec.Name+" · "+stamp)
		summary, issues := c.diagnosticIssues(&shown)
		showText(problem, problem, summary)
		showText(details, issueText, issues)

		var next *widget.Button
		switch {
		case shown.failure != nil && time.Now().Before(minExpiry(rec)):
			next = retry
		case shown.failure != nil || state == platform.Unauthorized:
			next = identity
		case state == platform.Waiting || state == platform.Recovering:
			next = paths
		}
		for _, b := range []*widget.Button{retry, identity, paths} {
			if b == next {
				b.Show()
			} else {
				b.Hide()
			}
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
		showText(checks, evidence, strings.Join(status, "\n"))
		if slices.Equal(previous, shown.events) {
			return
		}
		reversed := make([]string, len(shown.events))
		for i, event := range shown.events {
			reversed[len(reversed)-1-i] = event.at.Local().Format(time.DateTime) + "  " + c.stateText(event.state)
		}
		showText(logs, events, strings.Join(reversed, "\n"))
	})
}

func formatBytes(b uint64) string {
	const (
		kib = 1024
		mib = 1024 * kib
		gib = 1024 * mib
	)
	switch {
	case b >= gib:
		return fmt.Sprintf("%.2f GiB", float64(b)/gib)
	case b >= mib:
		return fmt.Sprintf("%.1f MiB", float64(b)/mib)
	case b >= kib:
		return fmt.Sprintf("%.1f KiB", float64(b)/kib)
	default:
		return fmt.Sprintf("%d B", b)
	}
}
