package ui

import (
	"bytes"
	"cmp"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/client/internal/platform"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
)

func (c *client) canQueryTopology(id string) bool {
	n := &c.update.Result.Snapshot.Node
	return id == c.activeID && n.Started && n.Ready && n.TopologyRead && c.update.State != platform.Stopping
}

func (c *client) topology(id string) {
	refresh := widget.NewButtonWithIcon(c.T("topology.refresh"), theme.ViewRefreshIcon(), nil)
	status, view := bodyText(""), container.NewVBox()
	page := c.openPage(c.T("topology.title"), container.NewVBox(status, view), false, refresh)
	var instance waysplice.InstanceID
	var grant string
	var available bool
	var selected [2]waysplice.PeerID
	var generation int
	refresh.OnTapped = func() {
		if refresh.Disabled() {
			return
		}
		refresh.Disable()
		status.SetText(c.T("lookup.busy"))
		view.RemoveAll()
		ticket := generation
		c.send(platform.Request{Topology: platform.QueryTopology}, func(r platform.Result, err error) {
			if c.page != page || c.activeID != id || ticket != generation {
				return
			}
			refresh.Enable()
			if err != nil {
				status.SetText(c.Explain(err))
				return
			}
			if r.Topology == nil {
				status.SetText(c.T("error.ended"))
				return
			}
			s := r.Topology
			summary := c.T("topology.summary", len(s.Reports), len(s.Missing))
			if s.Partial {
				summary += "  ·  " + c.T("topology.partial")
			}
			status.SetText(summary)
			view.Add(c.topologyView(s, &selected))
		})
	}
	refresh.Disable()
	c.subscribe(func() {
		n := &c.update.Result.Snapshot.Node
		allowed := c.canQueryTopology(id)
		if available == allowed && (!allowed || instance == n.Instance && grant == n.GrantSerial) {
			return
		}
		available, instance, grant = allowed, n.Instance, n.GrantSerial
		generation++
		selected = [2]waysplice.PeerID{}
		view.RemoveAll()
		if available {
			status.SetText("")
			refresh.Enable()
		} else {
			refresh.Disable()
			status.SetText(c.T("error.ended"))
		}
	})
	refresh.OnTapped()
}

type topologyLink struct {
	a, b  waysplice.PeerID
	relay bool
}

type topologyIndex struct {
	ids     []waysplice.PeerID
	names   map[waysplice.PeerID]string
	reports map[waysplice.PeerID][]*waysplice.TopologyReport
	links   []topologyLink
	partial map[topologyLink]bool
}

func indexTopology(s *waysplice.TopologySnapshot) topologyIndex {
	m := topologyIndex{
		names:   make(map[waysplice.PeerID]string),
		reports: make(map[waysplice.PeerID][]*waysplice.TopologyReport),
		partial: make(map[topologyLink]bool),
	}
	addresses := make(map[waysplice.PeerID]netip.Addr)
	for _, id := range s.Missing {
		addresses[id] = netip.Addr{}
	}
	for i := range s.Reports {
		r := &s.Reports[i]
		m.reports[r.Peer] = append(m.reports[r.Peer], r)
		addresses[r.Peer] = r.Addresses.IPv4
		for _, p := range r.Paths {
			// Each line summarizes every direct or relayed observation of the pair.
			link := topologyLink{r.Peer, p.Peer, len(p.Circuit) > 0}
			if bytes.Compare(link.a[:], link.b[:]) > 0 {
				link.a, link.b = link.b, link.a
			}
			if _, seen := m.partial[link]; !seen {
				m.links = append(m.links, link)
			}
			m.partial[link] = m.partial[link] || p.Evidence != "both"
			if !addresses[p.Peer].IsValid() {
				addresses[p.Peer] = p.Addresses.IPv4
			}
			for _, hop := range p.Circuit {
				if _, ok := addresses[hop]; !ok {
					addresses[hop] = netip.Addr{}
				}
			}
		}
	}
	m.ids = slices.SortedFunc(maps.Keys(addresses), func(a, b waysplice.PeerID) int {
		if addresses[a].IsValid() != addresses[b].IsValid() {
			if addresses[a].IsValid() {
				return -1
			}
			return 1
		}
		return cmp.Or(addresses[a].Compare(addresses[b]), bytes.Compare(a[:], b[:]))
	})
	// Fyne selects by label, so conflicting addresses must still identify one peer.
	used := make(map[string]bool)
	for i, id := range m.ids {
		ip := addresses[id]
		label := id.String()[:10]
		if ip.IsValid() {
			label = ip.String()
			if i > 0 && addresses[m.ids[i-1]] == ip || i+1 < len(m.ids) && addresses[m.ids[i+1]] == ip {
				label += " · " + id.String()[:10]
			}
		}
		if used[label] {
			label = id.String()
		}
		m.names[id], used[label] = label, true
	}
	return m
}

func (c *client) topologyView(s *waysplice.TopologySnapshot, selected *[2]waysplice.PeerID) fyne.CanvasObject {
	m := indexTopology(s)
	labels := make([]string, len(m.ids))
	for i, id := range m.ids {
		labels[i] = m.names[id]
	}
	first, second := widget.NewSelect(labels, nil), widget.NewSelect(labels, nil)
	second.PlaceHolder = c.T("topology.peer")
	body := container.NewVBox()
	var selectPair func(a, b waysplice.PeerID)
	selectPair = func(a, b waysplice.PeerID) {
		if a == b || m.names[b] == "" {
			b = waysplice.PeerID{}
		}
		*selected = [2]waysplice.PeerID{a, b}
		first.Selected, second.Selected = m.names[a], m.names[b]
		first.Refresh()
		second.Refresh()

		graph := m.graph(a, b, selectPair)
		items := []fyne.CanvasObject{container.NewHScroll(graph)}
		if len(graph.edges) > 0 {
			legend := container.New(layout.NewRowWrapLayout())
			for _, item := range []struct {
				title string
				color fyne.ThemeColorName
			}{{"topology.direct", theme.ColorNamePrimary}, {"topology.relay", theme.ColorNameWarning}, {"topology.partial", theme.ColorNameDisabled}} {
				line := canvas.NewRectangle(theme.Color(item.color))
				line.SetMinSize(fyne.NewSize(dp(19), dp(3)))
				legend.Add(container.NewHBox(container.NewCenter(line), widget.NewLabel(c.T(item.title))))
			}
			items = append(items, legend)
		}
		if len(graph.nodes) < len(m.ids) {
			items = append(items, bodyText(c.T("topology.shown", len(graph.nodes), len(m.ids))))
		}
		items = append(items, c.topologyDetails(&m, a, b))
		body.Objects = items
		body.Refresh()
	}
	first.OnChanged = func(string) {
		if i := first.SelectedIndex(); i >= 0 {
			selectPair(m.ids[i], selected[1])
		}
	}
	second.OnChanged = func(string) {
		if i := second.SelectedIndex(); i >= 0 {
			selectPair(selected[0], m.ids[i])
		}
	}
	if m.names[selected[0]] == "" {
		*selected = [2]waysplice.PeerID{s.Observer}
		for _, r := range m.reports[s.Observer] {
			if len(r.Paths) > 0 {
				selected[1] = r.Paths[0].Peer
				break
			}
		}
	}
	selectPair(selected[0], selected[1])
	return container.NewVBox(container.New(&actionLayout{equal: true}, first, second), body)
}

func (c *client) topologyDetails(m *topologyIndex, a, b waysplice.PeerID) fyne.CanvasObject {
	pair := [2]waysplice.PeerID{a, b}
	unlinked := b != (waysplice.PeerID{})
	for i, from := range pair {
		reports := m.reports[from]
		if len(reports) != 1 || reports[0].Conflict || reports[0].Truncated ||
			slices.ContainsFunc(reports[0].Paths, func(p waysplice.TopologyPath) bool { return p.Peer == pair[1-i] }) {
			unlinked = false
			break
		}
	}
	var details []fyne.CanvasObject
	for i, from := range pair {
		if from == (waysplice.PeerID{}) {
			continue
		}
		if len(m.reports[from]) == 0 {
			details = append(details, card(panel, container.NewVBox(wrappedHeading(m.names[from]+" · "+c.T("topology.missing")), monoText(from.String()))))
		}
		for _, r := range m.reports[from] {
			details = append(details, c.topologyReport(r, pair[1-i], m.names, unlinked))
		}
	}
	if len(details) == 2 && b != (waysplice.PeerID{}) {
		return container.New(&actionLayout{equal: true, minColumnWidth: dp(325)}, details...)
	}
	return container.NewVBox(details...)
}

func (c *client) topologyReport(r *waysplice.TopologyReport, other waysplice.PeerID, names map[waysplice.PeerID]string, unlinked bool) fyne.CanvasObject {
	title := r.Addresses.IPv4.String() + "  ·  " + r.Addresses.IPv6.String()
	if r.Conflict {
		title += "  ·  " + c.T("topology.conflict")
	}
	if r.Truncated {
		title += "  ·  " + c.T("topology.partial")
	}
	detail := container.NewVBox(wrappedHeading(title), bodyText(r.SampledAt.Local().Format(time.DateTime)),
		widget.NewAccordion(widget.NewAccordionItem(c.T("paths.ids"), container.NewVBox(monoText(r.Peer.String()), monoText(r.Instance.String())))))
	var paths []string
	for _, p := range r.Paths {
		if other != (waysplice.PeerID{}) && p.Peer != other {
			continue
		}
		route := []string{names[r.Peer], names[p.Peer]}
		link := strings.ToUpper(p.Transport) + " IPv4"
		if p.UnderlayIPv6 {
			link = strings.ToUpper(p.Transport) + " IPv6"
		}
		if len(p.Circuit) > 0 {
			route = route[:0]
			for _, hop := range p.Circuit {
				route = append(route, names[hop])
			}
			link = c.T("paths.firstHop", link)
		} else {
			link = c.T("paths.direct", link)
		}
		rtt := c.T("lookup.unmeasured")
		if p.RTT > 0 {
			rtt = p.RTT.Round(time.Microsecond).String()
		}
		health := "label.unknown"
		switch p.Health() {
		case "healthy":
			health = "topology.healthy"
		case "degraded":
			health = "paths.degraded"
		}
		paths = append(paths, c.pathRole(strings.Join(route, " → "), p.Active, p.Sending)+"  ·  "+c.T("topology."+p.Evidence)+"\n"+
			link+"  ·  "+c.pathDirection(p.Outgoing)+"  ·  "+c.T(health)+"\nRTT "+rtt+"  ·  "+c.T("paths.health", p.Jitter.Round(time.Microsecond).String(), p.Failures))
	}
	if len(paths) == 0 {
		state := "label.unknown"
		if unlinked {
			state = "topology.unlinked"
		} else if other == (waysplice.PeerID{}) && !r.Truncated && !r.Conflict {
			state = "paths.empty"
		}
		paths = append(paths, c.T(state))
	}
	detail.Add(bodyText(strings.Join(paths, "\n\n")))
	return card(panel, detail)
}
