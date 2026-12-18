package ui

import (
	"image/color"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/driver/mobile"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
)

func (c *client) showFileDialog(d *dialog.FileDialog) {
	_, size := c.window.Canvas().InteractiveArea()
	d.Resize(fyne.NewSize(min(dp(560), size.Width-dp(24)), min(dp(504), size.Height-dp(32))))
	d.SetOnClosed(func() { c.applyPendingSettings() })
	d.Show()
}

func (c *client) showMenu(anchor fyne.CanvasObject, items []*fyne.MenuItem, above bool) {
	cv := c.window.Canvas()
	menu := widget.NewPopUpMenu(fyne.NewMenu("", items...), cv)
	pos := c.app.Driver().AbsolutePositionForObject(anchor)
	size := menu.MinSize()
	size.Width = max(size.Width, dp(160))
	menu.Resize(size)
	if above {
		pos.Y -= size.Height + dp(4)
	} else {
		pos.X += anchor.Size().Width - size.Width
		pos.Y += anchor.Size().Height + dp(4)
	}
	_, area := cv.InteractiveArea()
	pos.X = max(dp(8), min(pos.X, area.Width-size.Width-dp(8)))
	pos.Y = max(dp(8), min(pos.Y, area.Height-size.Height-dp(8)))
	menu.ShowAtPosition(pos)
	restore := bindDismiss(cv, menu.Dismiss)
	menu.OnDismiss = func() {
		restore()
		menu.Hide()
		// A resize must wait for the top menu to close before docking the drawer.
		if drawer, ok := cv.Overlays().Top().(*networkDrawer); ok && drawer.Size().Width >= dp(dockWidthThreshold) {
			c.window.Content().Refresh()
		}
		c.applyPendingSettings()
	}
}

func bindDismiss(cv fyne.Canvas, dismiss func()) func() {
	owner := cv.Overlays().Top()
	previous := cv.OnTypedKey()
	cv.SetOnTypedKey(func(e *fyne.KeyEvent) {
		if e.Name == mobile.KeyBack || e.Name == fyne.KeyEscape {
			// Select and entry menus add a dismissible overlay above the form.
			if top := cv.Overlays().Top(); top != nil && top != owner {
				if menu, ok := top.(fyne.Tappable); ok {
					menu.Tapped(&fyne.PointEvent{})
				}
				return
			}
			dismiss()
		} else if previous != nil {
			previous(e)
		}
	})
	return func() { cv.SetOnTypedKey(previous) }
}

type modal struct {
	widget.BaseWidget
	client         *client
	title          *widget.Label
	scroll         *container.Scroll
	cancel, submit *widget.Button
	actions        []fyne.CanvasObject
	surface        *canvas.Rectangle
	width          float32
	destructive    bool
	closed         bool
	onClosed       func()
	restoreKeys    func()
}

func (c *client) newDialog(title, caption string, body fyne.CanvasObject) *modal {
	d := &modal{client: c, title: bodyText(title), scroll: container.NewVScroll(body), width: 480}
	d.ExtendBaseWidget(d)
	d.title.SizeName = theme.SizeNameHeadingText
	d.cancel = widget.NewButton(c.T("action.close"), d.close)
	if caption != "" {
		d.cancel.Text = c.T("action.cancel")
		d.submit = widget.NewButton(caption, nil)
	} else {
		d.width = 560
	}
	switch body.(type) {
	case *widget.Label, *widget.RadioGroup:
		d.width = 400
	}
	return d
}

func (c *client) details(title string, body fyne.CanvasObject) *modal {
	d := c.newDialog(title, "", body)
	d.show()
	return d
}

func (d *modal) show(extra ...*widget.Button) {
	cv := d.client.window.Canvas()
	buttons := append([]*widget.Button{d.cancel}, extra...)
	if d.submit != nil {
		buttons = append(buttons, d.submit)
	}
	for _, b := range buttons {
		b.Importance = widget.LowImportance
		t := actionTheme{Theme: d.client.app.Settings().Theme(), foreground: theme.ColorNamePrimary}
		if b == d.submit && d.destructive {
			t.foreground = theme.ColorNameError
		}
		d.actions = append(d.actions, container.NewThemeOverride(b, t))
	}
	cv.Overlays().Add(d)
	d.restoreKeys = bindDismiss(cv, func() {
		if !d.cancel.Disabled() {
			d.close()
		}
	})
}

func (d *modal) reflow() {
	if d.surface != nil {
		d.scroll.Content.Refresh()
		d.Refresh()
	}
}

func (d *modal) close() {
	cv := d.client.window.Canvas()
	if cv.Overlays().Top() != d {
		return
	}
	d.closed = true
	cv.Unfocus()
	d.restoreKeys()
	cv.Overlays().Remove(d)
	if d.onClosed != nil {
		d.onClosed()
	}
	d.client.applyPendingSettings()
}

func (d *modal) Tapped(e *fyne.PointEvent) {
	p, s := d.surface.Position(), d.surface.Size()
	if d.submit == nil && (e.Position.X < p.X || e.Position.Y < p.Y || e.Position.X > p.X+s.Width || e.Position.Y > p.Y+s.Height) {
		d.close()
	}
}

func (d *modal) CreateRenderer() fyne.WidgetRenderer {
	shade := canvas.NewRectangle(color.NRGBA{A: 82})
	d.surface = canvas.NewRectangle(theme.Color(theme.ColorNameOverlayBackground))
	d.surface.CornerRadius = theme.Size(theme.SizeNameDialogRadius)
	objects := []fyne.CanvasObject{shade, d.surface, d.title, d.scroll}
	return widget.NewSimpleRenderer(container.New(dialogLayout{d}, append(objects, d.actions...)...))
}

type dialogLayout struct{ *modal }

func (l dialogLayout) MinSize([]fyne.CanvasObject) fyne.Size { return fyne.Size{} }

func (l dialogLayout) Layout(objects []fyne.CanvasObject, size fyne.Size) {
	if size.IsZero() {
		return
	}
	objects[0].Resize(size)
	l.surface.FillColor = theme.Color(theme.ColorNameOverlayBackground)
	width := min(dp(l.width), max(1, size.Width-dp(32)))
	inset := dp(24) - theme.InnerPadding()
	contentWidth := max(1, width-2*inset)
	// Wrapped text needs the final viewport width before it can report its height.
	l.title.Resize(fyne.NewSize(contentWidth, l.title.MinSize().Height))
	l.scroll.Resize(fyne.NewSize(contentWidth, l.scroll.Size().Height))
	titleHeight := l.title.MinSize().Height
	gap := dp(8)
	minButton := dp(40)
	if l.client.mobile {
		minButton = dp(48)
	}
	var rowWidth, rowHeight, stackHeight float32
	for _, action := range l.actions {
		s := action.MinSize().Max(fyne.NewSquareSize(minButton))
		rowWidth += s.Width + gap
		rowHeight = max(rowHeight, s.Height)
		stackHeight += s.Height + gap
		action.Resize(s)
	}
	stacked := rowWidth-gap > contentWidth
	if stacked {
		rowHeight = stackHeight - gap
	}
	chrome := 2*inset + titleHeight + dp(16) + rowHeight
	bodyHeight := min(l.scroll.Content.MinSize().Height, max(1, min(dp(640), size.Height-dp(32))-chrome))
	height := chrome + bodyHeight
	x, y := (size.Width-width)/2, (size.Height-height)/2
	l.surface.Move(fyne.NewPos(x, y))
	l.surface.Resize(fyne.NewSize(width, height))
	x, y = x+inset, y+inset
	l.title.Move(fyne.NewPos(x, y))
	l.title.Resize(fyne.NewSize(contentWidth, titleHeight))
	y += titleHeight
	l.scroll.Move(fyne.NewPos(x, y))
	l.scroll.Resize(fyne.NewSize(contentWidth, bodyHeight))
	y += bodyHeight + dp(16)
	right := x + contentWidth
	for i := len(l.actions) - 1; i >= 0; i-- {
		action := l.actions[i]
		s := action.Size()
		if stacked {
			action.Move(fyne.NewPos(right-s.Width, y))
			y += s.Height + gap
		} else {
			action.Move(fyne.NewPos(right-s.Width, y+(rowHeight-s.Height)/2))
			right -= s.Width + gap
		}
	}
}
