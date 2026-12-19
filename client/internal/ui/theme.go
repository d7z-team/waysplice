package ui

import (
	"cmp"
	"image/color"
	"math"

	"gopkg.d7z.net/waysplice/client/internal/platform"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/driver/desktop"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
)

type palette struct {
	fyne.Theme
	regular, bold fyne.Resource
	display       platform.DisplayMetrics
	appearance    platform.Appearance
	scale         float32
}

const (
	panel    fyne.ThemeColorName = "panel"
	selected fyne.ThemeColorName = "selected"
)

func (p *palette) Color(name fyne.ThemeColorName, variant fyne.ThemeVariant) color.Color {
	s := p.appearance.Light
	dark := variant == theme.VariantDark
	if dark {
		s = p.appearance.Dark
	}
	resolve := func(role, light, night uint32) color.NRGBA {
		if role == 0 {
			role = light
			if dark {
				role = night
			}
		}
		return color.NRGBA{R: uint8(role >> 16), G: uint8(role >> 8), B: uint8(role), A: 255}
	}
	switch name {
	case theme.ColorNameForeground:
		return resolve(s.OnSurface, 0x182e3d, 0xe5f0f0)
	case theme.ColorNameForegroundOnPrimary:
		return resolve(s.OnPrimary, 0xffffff, 0x003730)
	case theme.ColorNameForegroundOnError:
		return resolve(s.OnError, 0xffffff, 0x380a0a)
	case theme.ColorNameForegroundOnWarning:
		return resolve(0, 0xffffff, 0x301c00)
	case theme.ColorNameForegroundOnSuccess:
		return resolve(0, 0xffffff, 0x00301e)
	case theme.ColorNameSeparator:
		return resolve(s.OutlineVariant, 0xdee7ec, 0x37464a)
	case theme.ColorNameBackground:
		return resolve(s.Surface, 0xf4f6f9, 0x131b1e)
	case theme.ColorNameDisabledButton:
		return resolve(s.Panel, 0xe8edf1, 0x242f33)
	case theme.ColorNameDisabled:
		return resolve(s.Outline, 0x6c7c86, 0x8b9ea2)
	case theme.ColorNamePlaceHolder:
		return resolve(s.OnSurfaceVariant, 0x53636f, 0xa9bec0)
	case theme.ColorNameButton:
		return resolve(s.Button, 0xe7edf2, 0x2a383c)
	case theme.ColorNameInputBackground, panel:
		return resolve(s.Panel, 0xffffff, 0x1f2a2d)
	case theme.ColorNameInputBorder:
		return resolve(s.Outline, 0xc4d1d8, 0x44565c)
	case theme.ColorNameOverlayBackground, theme.ColorNameMenuBackground:
		return resolve(s.Overlay, 0xf5f9f9, 0x253134)
	case theme.ColorNamePrimary, theme.ColorNameHyperlink, theme.ColorNameHover, theme.ColorNameFocus, theme.ColorNamePressed, theme.ColorNameSelection:
		primary := resolve(s.Primary, 0x006a60, 0x6bdac8)
		switch name {
		case theme.ColorNameHover:
			primary.A = 20
		case theme.ColorNamePressed:
			primary.A = 40
		case theme.ColorNameFocus:
			primary.A = 90
		case theme.ColorNameSelection:
			primary.A = 52
		}
		return primary
	case theme.ColorNameError:
		return resolve(s.Error, 0xba1a1a, 0xff8a80)
	case theme.ColorNameWarning:
		return resolve(0, 0x9a5500, 0xffc15e)
	case theme.ColorNameSuccess:
		return resolve(0, 0x006e48, 0x62dea8)
	case selected:
		return resolve(s.SecondaryContainer, 0xdaf4ed, 0x0d4841)
	default:
		return p.Theme.Color(name, variant)
	}
}

func animationsEnabled() bool {
	settings := fyne.CurrentApp().Settings()
	p, _ := settings.Theme().(*palette)
	return settings.ShowAnimations() && (p == nil || !p.appearance.ReducedMotion)
}

func (p *palette) Size(name fyne.ThemeSizeName) float32 {
	size := p.Theme.Size(name)
	switch name {
	case "dp":
		size = 1
	case theme.SizeNameButtonRadius, theme.SizeNameInputRadius:
		size = 8
	case theme.SizeNameMenuRadius:
		size = 12
	case theme.SizeNameDialogRadius:
		size = 28
	case theme.SizeNameWindowButtonRadius:
		return size
	}
	if p.display.Density == 0 {
		return size
	}
	switch name {
	case theme.SizeNameText:
		return p.display.Text / p.scale
	case theme.SizeNameHeadingText:
		return p.display.Heading / p.scale
	case theme.SizeNameSubHeadingText:
		return p.display.Subheading / p.scale
	case theme.SizeNameCaptionText:
		return p.display.Caption / p.scale
	case theme.SizeNameInlineIcon:
		size = 24
	case theme.SizeNameInnerPadding:
		size = 12
	}
	return size * (p.display.Density / p.scale)
}

type actionTheme struct {
	fyne.Theme
	foreground fyne.ThemeColorName
}

func (t actionTheme) Color(name fyne.ThemeColorName, variant fyne.ThemeVariant) color.Color {
	if name == theme.ColorNameForeground {
		name = t.foreground
	}
	return t.Theme.Color(name, variant)
}

func (t actionTheme) Size(name fyne.ThemeSizeName) float32 {
	if name == theme.SizeNameButtonRadius {
		return dp(24)
	}
	return t.Theme.Size(name)
}

func dp(value float32) float32 {
	return value * cmp.Or(theme.Size("dp"), 1)
}

// Fyne can set the Android canvas scale after the first view has been built.
type displayLayout struct {
	client *client
	scale  float32
}

func (l *displayLayout) MinSize(objects []fyne.CanvasObject) fyne.Size {
	return objects[0].MinSize()
}

func (l *displayLayout) Layout(objects []fyne.CanvasObject, size fyne.Size) {
	objects[0].Resize(size)
	if scale := l.client.window.Canvas().Scale(); scale != l.scale {
		l.scale = scale
		fyne.Do(func() { l.client.applyPendingSettings() })
	}
}

func (c *client) setHomeContent(content fyne.CanvasObject) {
	if c.display.Density > 0 {
		p := c.app.Settings().Theme().(*palette)
		content = container.New(&displayLayout{client: c, scale: p.scale}, content)
	}
	c.window.SetContent(content)
}

func heading(text string) *widget.Label {
	l := widget.NewLabelWithStyle(text, fyne.TextAlignLeading, fyne.TextStyle{Bold: true})
	l.SizeName = theme.SizeNameHeadingText
	return l
}

func setLabelText(label *widget.Label, text string) {
	if label.Text != text {
		label.SetText(text)
	}
}

func bodyText(text string) *widget.Label {
	l := widget.NewLabel(text)
	l.Wrapping = fyne.TextWrapWord
	return l
}

func monoText(text string) *widget.Label {
	l := widget.NewLabelWithStyle(text, fyne.TextAlignLeading, fyne.TextStyle{Monospace: true})
	l.Wrapping = fyne.TextWrapBreak
	l.Selectable = true
	return l
}

func centerY(o fyne.CanvasObject) *fyne.Container {
	return container.New(layout.NewCustomPaddedVBoxLayout(0), layout.NewSpacer(), o, layout.NewSpacer())
}

type compactTextTheme struct{ fyne.Theme }

func (t compactTextTheme) Size(name fyne.ThemeSizeName) float32 {
	if name == theme.SizeNameInnerPadding {
		return dp(4)
	}
	return t.Theme.Size(name)
}

func kvRow(key string, value *widget.Label) fyne.CanvasObject {
	k := bodyText(key)
	k.TextStyle.Bold = true
	return container.New(&pairLayout{}, k, value)
}

// Keep each value together when labels need to stack.
type pairLayout struct {
	trailing, stacked bool
}

func (l *pairLayout) MinSize(objects []fyne.CanvasObject) fyne.Size {
	a, b := objects[0].MinSize(), objects[1].MinSize()
	size := a.Max(b)
	if l.stacked {
		size.Height = a.Height + b.Height
	}
	return size
}

func (l *pairLayout) Layout(objects []fyne.CanvasObject, size fyne.Size) {
	var widths [2]float32
	for i, o := range objects {
		text := o.(*widget.Label)
		style := text.Theme()
		fontSize := style.Size(cmp.Or(text.SizeName, theme.SizeNameText))
		textWidth := fyne.MeasureText(text.Text, fontSize, text.TextStyle).Width
		// Fyne subtracts the padding again, and float32 roundoff can wrap the last glyph.
		widths[i] = float32(math.Ceil(float64(textWidth) + 2*float64(style.Size(theme.SizeNameInnerPadding))))
	}
	l.stacked = size.Width < widths[0]+widths[1]
	if l.stacked {
		layout.NewCustomPaddedVBoxLayout(0).Layout(objects, size)
		return
	}
	if l.trailing {
		widths[0] = size.Width - widths[1]
	} else {
		widths[1] = size.Width - widths[0]
	}
	var x float32
	for i, o := range objects {
		height := o.MinSize().Height
		o.Resize(fyne.NewSize(widths[i], height))
		o.Move(fyne.NewPos(x, (size.Height-height)/2))
		x += widths[i]
	}
}

func pad(x, y float32, o fyne.CanvasObject) *fyne.Container {
	x, y = dp(x), dp(y)
	return container.New(layout.NewCustomPaddedLayout(y, y, x, x), o)
}

func action(label string, res fyne.Resource, fn func()) *widget.Button {
	b := widget.NewButtonWithIcon(label, res, fn)
	b.Alignment = widget.ButtonAlignLeading
	b.Importance = widget.LowImportance
	return b
}

// Allow a vertical scroll view to shrink below the width of two adjacent controls.
type actionLayout struct {
	equal, stacked bool
}

func (l *actionLayout) MinSize(objects []fyne.CanvasObject) fyne.Size {
	a, b := objects[0].MinSize(), objects[1].MinSize()
	if l.stacked {
		return fyne.NewSize(max(a.Width, b.Width), a.Height+dp(8)+b.Height)
	}
	return a.Max(b)
}

func (l *actionLayout) Layout(objects []fyne.CanvasObject, size fyne.Size) {
	left, right := objects[0], objects[1]
	a, b := left.MinSize(), right.MinSize()
	width := size.Width - dp(8)
	if l.equal {
		l.stacked = width < 2*max(a.Width, b.Width)
	} else {
		l.stacked = width < max(dp(168), a.Width)+b.Width
	}
	switch {
	case l.stacked:
		layout.NewCustomPaddedVBoxLayout(dp(8)).Layout(objects, size)
	case l.equal:
		left.Resize(fyne.NewSize(width/2, size.Height))
		left.Move(fyne.NewPos(0, 0))
		right.Resize(left.Size())
		right.Move(fyne.NewPos(width/2+dp(8), 0))
	default:
		left.Resize(fyne.NewSize(width-b.Width, a.Height))
		left.Move(fyne.NewPos(0, (size.Height-a.Height)/2))
		right.Resize(b)
		right.Move(fyne.NewPos(size.Width-b.Width, (size.Height-b.Height)/2))
	}
}

func (c *client) brand(size float32) fyne.CanvasObject {
	image := canvas.NewImageFromResource(c.app.Icon())
	image.FillMode = canvas.ImageFillContain
	image.SetMinSize(fyne.NewSquareSize(dp(size)))
	return container.NewCenter(image)
}

type themedCard struct {
	widget.BaseWidget
	bg     fyne.ThemeColorName
	radius float32
	padX   float32
	padY   float32
	body   fyne.CanvasObject
}

func card(bg fyne.ThemeColorName, body fyne.CanvasObject) *themedCard {
	return newThemedCard(bg, 16, 12, 8, body)
}

func newThemedCard(bg fyne.ThemeColorName, radius, padX, padY float32, body fyne.CanvasObject) *themedCard {
	c := &themedCard{bg: bg, radius: radius, padX: padX, padY: padY, body: body}
	c.ExtendBaseWidget(c)
	return c
}

func (c *themedCard) CreateRenderer() fyne.WidgetRenderer {
	rect := canvas.NewRectangle(theme.Color(c.bg))
	rect.CornerRadius = dp(c.radius)
	content := container.NewStack(rect, pad(c.padX, c.padY, c.body))
	return &themedCardRenderer{WidgetRenderer: widget.NewSimpleRenderer(content), card: c, rect: rect}
}

type themedCardRenderer struct {
	fyne.WidgetRenderer
	card *themedCard
	rect *canvas.Rectangle
}

func (r *themedCardRenderer) Refresh() {
	r.rect.FillColor = theme.Color(r.card.bg)
	r.WidgetRenderer.Refresh()
}

type rowButton struct {
	widget.Button
	title   string
	dismiss func()
}

func (b *rowButton) AccessibilityLabel() string { return b.title }
func (b *rowButton) Cursor() desktop.Cursor     { return desktop.PointerCursor }

func newRowButton(title string, icon fyne.Resource, tap func()) *rowButton {
	btn := &rowButton{title: title}
	btn.Icon, btn.Alignment, btn.Importance, btn.OnTapped = icon, widget.ButtonAlignLeading, widget.LowImportance, tap
	btn.ExtendBaseWidget(btn)
	return btn
}

func (btn *rowButton) withLabel(value *widget.Label) fyne.CanvasObject {
	value.Wrapping = fyne.TextWrapWord
	text := container.New(&pairLayout{trailing: true}, bodyText(btn.title), value)
	arrow := container.NewCenter(widget.NewIcon(theme.NavigateNextIcon()))
	inset := theme.IconInlineSize() + theme.InnerPadding()
	content := container.New(layout.NewCustomPaddedLayout(0, 0, inset, dp(8)), container.NewBorder(nil, nil, nil, arrow, text))
	return container.NewStack(btn, content)
}

type maxWidthLayout struct {
	max float32
}

func (l maxWidthLayout) Layout(objects []fyne.CanvasObject, size fyne.Size) {
	w := min(size.Width, dp(l.max))
	x := (size.Width - w) / 2
	for _, o := range objects {
		o.Move(fyne.NewPos(x, 0))
		o.Resize(fyne.NewSize(w, size.Height))
	}
}

func (l maxWidthLayout) MinSize(objects []fyne.CanvasObject) fyne.Size {
	var minSize fyne.Size
	for _, o := range objects {
		minSize = minSize.Max(o.MinSize())
	}
	return minSize
}
