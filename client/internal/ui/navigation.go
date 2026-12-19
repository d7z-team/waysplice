package ui

import (
	"context"
	"image/color"
	"time"

	"gopkg.d7z.net/waysplice/client/internal/platform"
	"gopkg.d7z.net/waysplice/client/internal/profile"
	"gopkg.d7z.net/waysplice/service"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/driver/mobile"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
)

const dockWidthThreshold = 720

var (
	vpnIcon = theme.NewThemedResource(fyne.NewStaticResource("vpn.svg", []byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="24" height="24">
<path fill-rule="evenodd" d="M12 1 3 5v6c0 5.2 3.9 10 9 12 5.1-2 9-6.8 9-12V5zM12 3.2l7 3.1V11c0 4.3-3.1 8-7 9.8C8.1 19 5 15.3 5 11V6.3zM11 12.2a2.3 2.3 0 1 1 2 0V16h-2z"/>
</svg>`)))
	forwardIcon = theme.NewThemedResource(fyne.NewStaticResource("forward.svg", []byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="24" height="24">
<path d="M3 6h14l-2.5-2.5L16 2l6 6H3zm18 12H7l2.5 2.5L8 22l-6-6h19z"/>
</svg>`)))
)

type navigation struct {
	client            *client
	dock              *fyne.Container
	sidebar           fyne.CanvasObject
	menu, add         *rowButton
	headerWidth       float32
	list              *container.Scroll
	current, settings *themedCard
	drawer            *networkDrawer
	cancelExpiry      context.CancelFunc
	updateCurrent     func(profile.Record)
}

func (c *client) bindNetworkActions(busy *widget.Activity, actions ...fyne.Disableable) {
	c.subscribe(func() {
		for _, action := range actions {
			if c.busy || c.update.State == platform.Stopping {
				action.Disable()
			} else {
				action.Enable()
			}
		}
		if c.busy {
			busy.Show()
			busy.Start()
		} else {
			busy.Stop()
			busy.Hide()
		}
	})
}

func (c *client) newNavigation(busy *widget.Activity) *navigation {
	n := &navigation{client: c, dock: container.NewStack()}
	n.menu = newRowButton(c.T("network.list"), theme.MenuIcon(), n.open)
	n.add = newRowButton(c.T("action.add"), theme.ContentAddIcon(), func() {
		c.showMenu(n.add, []*fyne.MenuItem{
			fyne.NewMenuItemWithIcon(c.T("network.import"), theme.FolderOpenIcon(), func() {
				n.dismiss()
				c.leave(nil, func() { c.importFile(nil, false) })
			}),
			fyne.NewMenuItemWithIcon(c.T("request.new"), theme.DocumentCreateIcon(), func() {
				n.dismiss()
				c.leave(nil, c.newRequest)
			}),
		}, false)
	})
	n.add.Text, n.add.dismiss = n.add.title, n.dismiss
	c.bindNetworkActions(busy, n.add)
	brand := heading("Waysplice")
	brand.Truncation = fyne.TextTruncateEllipsis
	add := container.NewThemeOverride(n.add, actionTheme{Theme: c.app.Settings().Theme(), foreground: theme.ColorNamePrimary})
	title := widget.NewLabel(c.T("network.list"))
	n.headerWidth = title.MinSize().Width + add.MinSize().Width + theme.Padding() + dp(24)
	top := container.NewVBox(pad(8, 4, container.NewBorder(nil, nil, c.brand(32), nil, centerY(brand))),
		container.NewBorder(nil, nil, nil, add, centerY(title)))

	rows := make([]fyne.CanvasObject, 0, len(c.records)+1)
	var pending []fyne.CanvasObject
	for _, rec := range c.records {
		entry := n.networkRow(rec)
		if rec.ID == c.viewingID {
			entry.bg = selected
			n.current = entry
		}
		if len(rec.CSR) != 0 {
			pending = append(pending, entry)
		} else {
			rows = append(rows, entry)
		}
	}
	if len(pending) > 0 {
		rows = append(rows, pad(0, 4, bodyText(c.T("request.pending"))))
		rows = append(rows, pending...)
	}
	n.list = container.NewVScroll(container.NewVBox(rows...))
	n.list.SetMinSize(fyne.NewSize(0, dp(56)))
	settings := newRowButton(c.T("preferences.title"), theme.SettingsIcon(), func() {
		n.dismiss()
		if c.page == nil || c.page.refreshPreferences == nil {
			c.leave(nil, c.applicationSettings)
		}
	})
	settings.Text, settings.dismiss = settings.title, n.dismiss
	n.settings = newThemedCard(panel, 18, 0, 0, settings)
	sign := newRowButton(c.T("ca.title"), theme.DocumentCreateIcon(), func() {
		n.dismiss()
		c.leave(nil, c.openSigning)
	})
	sign.Text, sign.dismiss = sign.title, n.dismiss
	footer := container.NewVBox(widget.NewSeparator(), sign, n.settings)
	// Let very short windows scroll the entire sidebar when the fixed parts no longer fit.
	body := container.NewVScroll(container.NewBorder(top, footer, nil, nil, n.list))
	n.sidebar = newThemedCard(panel, 0, 12, 12, body)
	return n
}

func (n *navigation) networkRow(rec profile.Record) *themedCard {
	c := n.client
	id := rec.ID
	row := newRowButton(rec.Name, vpnIcon, func() {
		n.dismiss()
		c.switchTo(id)
	})
	row.dismiss = n.dismiss
	name := widget.NewLabel(rec.Name)
	name.Truncation = fyne.TextTruncateEllipsis
	lines := container.New(layout.NewCustomPaddedVBoxLayout(0), name)
	if len(rec.CSR) != 0 {
		row.Icon = theme.DocumentCreateIcon()
	} else {
		modeLabel, status := bodyText(""), bodyText("")
		modeLabel.SizeName, status.SizeName = theme.SizeNameCaptionText, theme.SizeNameCaptionText
		modeLabel.Importance = widget.LowImportance
		caption := container.New(&pairLayout{}, modeLabel, status)
		lines.Add(caption)
		var expiry time.Time
		update := func(r profile.Record) {
			expiry = minExpiry(r)
			if r.Profile.Mode == service.ModeForward {
				modeLabel.SetText(c.T("network.forward"))
				row.SetIcon(forwardIcon)
			} else {
				modeLabel.SetText("VPN")
				row.SetIcon(vpnIcon)
			}
		}
		update(rec)
		if id == c.viewingID {
			n.updateCurrent = update
		}
		c.subscribe(func() {
			state, expired := c.networkState(id, expiry)
			text, importance := "", widget.MediumImportance
			if state != platform.Idle {
				text = "• " + c.stateText(state)
				switch state {
				case platform.Online:
					importance = widget.SuccessImportance
				case platform.Failed, platform.Unauthorized:
					importance = widget.DangerImportance
					if expired {
						text = "• " + c.T("label.expired")
					}
				}
			}
			if status.Text != text || status.Importance != importance {
				height := caption.MinSize().Height
				status.Importance = importance
				status.SetText(text)
				caption.Refresh()
				if n.list != nil && height != caption.MinSize().Height {
					n.list.Refresh()
				}
			}
		})
	}
	text := container.NewThemeOverride(lines, compactTextTheme{c.app.Settings().Theme()})
	inset := theme.IconInlineSize() + theme.InnerPadding() + dp(8)
	content := container.New(layout.NewCustomPaddedLayout(dp(3), dp(3), inset, dp(8)), centerY(text))
	return newThemedCard(panel, 18, 0, 0, container.NewStack(row, content))
}

func (n *navigation) scheduleExpiry(since time.Time) {
	if n.cancelExpiry != nil {
		n.cancelExpiry()
		n.cancelExpiry = nil
	}
	var next time.Time
	for _, r := range n.client.records {
		expiry := minExpiry(r)
		if len(r.CSR) == 0 && expiry.After(since) && (next.IsZero() || expiry.Before(next)) {
			next = expiry
		}
	}
	if next.IsZero() {
		return
	}
	ctx, cancel := context.WithDeadline(context.Background(), next)
	n.cancelExpiry = cancel
	context.AfterFunc(ctx, func() {
		if ctx.Err() != context.DeadlineExceeded {
			return
		}
		fyne.Do(func() {
			if n.client.nav == n {
				started := time.Now()
				n.client.notify()
				n.client.refreshTray()
				n.scheduleExpiry(started)
			}
		})
	})
}

func (n *navigation) selectSettings(on bool) {
	n.current.bg, n.settings.bg = selected, panel
	if on {
		n.current.bg, n.settings.bg = panel, selected
	}
	n.current.Refresh()
	n.settings.Refresh()
}

func (n *navigation) revealCurrent() {
	n.list.Refresh()
	top, height := n.current.Position().Y, n.current.Size().Height
	visible := n.list.Size().Height
	if top < n.list.Offset.Y || top+height > n.list.Offset.Y+visible {
		n.list.ScrollToOffset(fyne.NewPos(0, max(0, top-(visible-height)/2)))
	}
}

func (n *navigation) fitAdd(width float32) {
	label := n.add.title
	if width < n.headerWidth {
		label = ""
	}
	if n.add.Text != label {
		n.add.SetText(label)
	}
}

// The dock must not impose its minimum width on a window that can collapse it.
func (n *navigation) MinSize(objects []fyne.CanvasObject) fyne.Size {
	return objects[1].MinSize()
}

func (n *navigation) Layout(objects []fyne.CanvasObject, size fyne.Size) {
	cv := n.client.window.Canvas()
	var left float32
	if size.Width >= dp(dockWidthThreshold) && (n.drawer == nil || cv.Overlays().Top() == n.drawer) {
		docking := n.menu.Visible()
		if docking {
			if n.drawer != nil {
				n.detach()
				fyne.Do(func() { n.client.applyPendingSettings() })
			}
			if cv.Focused() == n.menu {
				cv.Unfocus()
			}
			n.menu.Hide()
			n.dock.Add(n.sidebar)
		}
		width := min(dp(320), max(dp(272), n.headerWidth, n.sidebar.MinSize().Width))
		n.fitAdd(width)
		n.dock.Resize(fyne.NewSize(width, size.Height))
		if docking {
			n.revealCurrent()
		}
		left = width + theme.Padding()
	} else if !n.menu.Visible() {
		n.dock.RemoveAll()
		n.menu.Show()
		if row, ok := cv.Focused().(*rowButton); ok && row.dismiss != nil {
			cv.Focus(n.menu)
		}
	}
	objects[1].Move(fyne.NewPos(left, 0))
	objects[1].Resize(fyne.NewSize(size.Width-left, size.Height))
}

func (n *navigation) open() {
	cv := n.client.window.Canvas()
	if n.client.nav != n || !n.menu.Visible() || cv.Overlays().Top() != nil {
		return
	}
	d := &networkDrawer{nav: n, shade: canvas.NewRectangle(color.NRGBA{A: 110})}
	d.ExtendBaseWidget(d)
	n.drawer = d
	cv.Overlays().Add(d)
	d.restoreKeys = bindDismiss(cv, n.dismiss)
	n.client.notify()
	n.revealCurrent()
	if !n.client.mobile {
		cv.Focus(n.add)
	}
	if !animationsEnabled() {
		d.slide(1)
		return
	}
	d.animation = fyne.NewAnimation(180*time.Millisecond, d.slide)
	d.animation.Curve = fyne.AnimationEaseOut
	d.animation.Start()
}

// Remove only our own top overlay. Removing a lower Fyne overlay also removes all dialogs above it.
func (n *navigation) detach() bool {
	cv := n.client.window.Canvas()
	if n.drawer == nil || cv.Overlays().Top() != n.drawer {
		return false
	}
	if n.drawer.animation != nil {
		n.drawer.animation.Stop()
	}
	cv.Unfocus()
	n.drawer.restoreKeys()
	cv.Overlays().Remove(n.drawer)
	n.drawer = nil
	return true
}

func (n *navigation) dismiss() {
	if !n.detach() {
		return
	}
	if !n.client.applyPendingSettings() && !n.client.mobile {
		n.client.window.Canvas().Focus(n.menu)
	}
}

// Fyne sends key events directly to the focused control instead of the canvas.
func (b *rowButton) TypedKey(e *fyne.KeyEvent) {
	switch e.Name {
	case fyne.KeyEscape, mobile.KeyBack:
		if b.dismiss != nil {
			b.dismiss()
		}
	case fyne.KeyReturn, fyne.KeyEnter:
		b.Tapped(nil)
	default:
		b.Button.TypedKey(e)
	}
}

type networkDrawer struct {
	widget.BaseWidget
	nav         *navigation
	shade       *canvas.Rectangle
	animation   *fyne.Animation
	progress    float32
	restoreKeys func()
}

func (d *networkDrawer) CreateRenderer() fyne.WidgetRenderer {
	return widget.NewSimpleRenderer(container.NewWithoutLayout(d.shade, d.nav.sidebar))
}

func (d *networkDrawer) Resize(size fyne.Size) {
	d.BaseWidget.Resize(size)
	d.shade.Resize(size)
	width := min(dp(320), max(0, size.Width-dp(56)))
	d.nav.fitAdd(width)
	d.nav.sidebar.Resize(fyne.NewSize(width, size.Height))
	d.slide(d.progress)
}

func (d *networkDrawer) slide(progress float32) {
	d.progress = progress
	side := d.nav.sidebar
	side.Move(fyne.NewPos((progress-1)*side.Size().Width, 0))
}

func (d *networkDrawer) Tapped(e *fyne.PointEvent) {
	if e.Position.X >= d.nav.sidebar.Size().Width*d.progress {
		d.nav.dismiss()
	}
}
