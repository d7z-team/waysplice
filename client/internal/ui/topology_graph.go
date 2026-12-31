package ui

import (
	"math"
	"slices"

	"gopkg.d7z.net/waysplice"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
)

type topologyEdge struct {
	topologyLink
	line *canvas.Line
}

// The graph shows a bounded neighborhood. The two selectors cover every member.
type topologyGraph struct {
	widget.BaseWidget
	nodes      []waysplice.PeerID
	buttons    []*widget.Button
	edges      []topologyEdge
	selectPair func(waysplice.PeerID, waysplice.PeerID)
}

func (m *topologyIndex) graph(a, b waysplice.PeerID, selectPair func(waysplice.PeerID, waysplice.PeerID)) *topologyGraph {
	g := &topologyGraph{selectPair: selectPair}
	g.ExtendBaseWidget(g)
	add := func(id waysplice.PeerID) {
		if len(g.nodes) < 32 && id != (waysplice.PeerID{}) && !slices.Contains(g.nodes, id) {
			g.nodes = append(g.nodes, id)
		}
	}
	if len(m.ids) > 6 {
		add(a)
		add(b)
		for _, id := range []waysplice.PeerID{a, b} {
			for _, r := range m.reports[id] {
				for _, path := range r.Paths {
					if path.Peer != a && path.Peer != b {
						continue
					}
					for _, hop := range path.Circuit {
						add(hop)
					}
				}
			}
		}
		for _, link := range m.links {
			switch {
			case link.a == a || link.a == b:
				add(link.b)
			case link.b == a || link.b == b:
				add(link.a)
			}
		}
	}
	for _, id := range m.ids {
		add(id)
	}
	for _, id := range g.nodes {
		btn := widget.NewButton(m.names[id], func() {
			if id == a {
				selectPair(a, waysplice.PeerID{})
				return
			}
			selectPair(id, a)
		})
		switch {
		case id == a:
			btn.Importance = widget.HighImportance
		case id == b:
			btn.Importance = widget.SuccessImportance
		case len(m.reports[id]) == 0:
			btn.Importance = widget.WarningImportance
		}
		g.buttons = append(g.buttons, btn)
	}
	for _, link := range m.links {
		if !slices.Contains(g.nodes, link.a) || !slices.Contains(g.nodes, link.b) {
			continue
		}
		color := theme.ColorNamePrimary
		if m.partial[link] {
			color = theme.ColorNameDisabled
		} else if link.relay {
			color = theme.ColorNameWarning
		}
		line := canvas.NewLine(theme.Color(color))
		line.StrokeWidth = dp(2)
		if link.a == a && link.b == b || link.a == b && link.b == a {
			line.StrokeWidth = dp(4)
		}
		g.edges = append(g.edges, topologyEdge{link, line})
	}
	return g
}

func (g *topologyGraph) Tapped(e *fyne.PointEvent) {
	best := float64(dp(14))
	var chosen *topologyEdge
	for i := range g.edges {
		line := g.edges[i].line
		d := line.Position2.Subtract(line.Position1)
		p := e.Position.Subtract(line.Position1)
		scale := min(float32(1), max(float32(0), (p.X*d.X+p.Y*d.Y)/(d.X*d.X+d.Y*d.Y)))
		if distance := math.Hypot(float64(p.X-scale*d.X), float64(p.Y-scale*d.Y)); distance < best {
			best, chosen = distance, &g.edges[i]
		}
	}
	if chosen != nil {
		g.selectPair(chosen.a, chosen.b)
	}
}

func (g *topologyGraph) CreateRenderer() fyne.WidgetRenderer {
	parts := make([]fyne.CanvasObject, 0, len(g.edges)+len(g.buttons))
	for _, e := range g.edges {
		parts = append(parts, e.line)
	}
	for _, btn := range g.buttons {
		parts = append(parts, btn)
	}
	return widget.NewSimpleRenderer(container.New(topologyLayout{g}, parts...))
}

type topologyLayout struct{ g *topologyGraph }

func (l topologyLayout) MinSize([]fyne.CanvasObject) fyne.Size {
	size := fyne.Size{}
	for _, btn := range l.g.buttons {
		size = size.Max(btn.MinSize())
	}
	count := float32(len(l.g.nodes))
	if count < 2 {
		return size.Add(fyne.NewSize(0, dp(8)))
	}
	if count == 2 {
		return fyne.NewSize(2*size.Width+dp(52), size.Height+dp(36))
	}
	// On the diagonal, adjacent buttons share both horizontal and vertical space.
	diameter := float32(math.Sqrt2 / math.Sin(math.Pi/float64(count)))
	return fyne.NewSize(size.Width+max(dp(150), diameter*(size.Width+dp(4))), size.Height+max(dp(148), diameter*(size.Height+dp(4))))
}

func (l topologyLayout) Layout(_ []fyne.CanvasObject, size fyne.Size) {
	g := l.g
	positions := make(map[waysplice.PeerID]fyne.Position, len(g.nodes))
	for i, btn := range g.buttons {
		dim := btn.MinSize()
		pt := fyne.NewPos(size.Width/2, size.Height/2)
		if len(g.nodes) > 1 {
			angle := float64(i) * 2 * math.Pi / float64(len(g.nodes))
			if len(g.nodes) > 6 {
				angle += math.Pi
			} else if len(g.nodes) > 2 {
				angle -= math.Pi / 2
			}
			pt.X += float32(math.Cos(angle)) * (size.Width - dim.Width) / 2
			pt.Y += float32(math.Sin(angle)) * (size.Height - dim.Height) / 2
		}
		positions[g.nodes[i]] = pt
		btn.Move(pt.Subtract(fyne.NewPos(dim.Width/2, dim.Height/2)))
		btn.Resize(dim)
	}
	for _, e := range g.edges {
		start, end := positions[e.a], positions[e.b]
		if e.relay {
			angle := math.Atan2(float64(end.Y-start.Y), float64(end.X-start.X))
			shift := fyne.NewPos(-dp(8)*float32(math.Sin(angle)), dp(8)*float32(math.Cos(angle)))
			start, end = start.Add(shift), end.Add(shift)
		}
		e.line.Position1, e.line.Position2 = start, end
		e.line.Refresh()
	}
}
