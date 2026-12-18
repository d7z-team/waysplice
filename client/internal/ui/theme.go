package ui

import (
	"image/color"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/driver/desktop"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
)

type palette struct{ fyne.Theme }

const (
	panel       fyne.ThemeColorName = "panel"
	selected    fyne.ThemeColorName = "selected"
	surfaceWarn fyne.ThemeColorName = "surfaceWarn"
	surfaceErr  fyne.ThemeColorName = "surfaceErr"
)

func (p palette) Color(name fyne.ThemeColorName, variant fyne.ThemeVariant) color.Color {
	var light, dark color.NRGBA
	switch name {
	case theme.ColorNameForeground:
		light, dark = color.NRGBA{24, 46, 61, 255}, color.NRGBA{229, 240, 240, 255}
	case theme.ColorNameForegroundOnPrimary:
		light, dark = color.NRGBA{255, 255, 255, 255}, color.NRGBA{0, 55, 48, 255}
	case theme.ColorNameForegroundOnError:
		light, dark = color.NRGBA{255, 255, 255, 255}, color.NRGBA{56, 10, 10, 255}
	case theme.ColorNameForegroundOnWarning:
		light, dark = color.NRGBA{255, 255, 255, 255}, color.NRGBA{48, 28, 0, 255}
	case theme.ColorNameForegroundOnSuccess:
		light, dark = color.NRGBA{255, 255, 255, 255}, color.NRGBA{0, 48, 30, 255}
	case theme.ColorNameSeparator:
		light, dark = color.NRGBA{222, 231, 236, 255}, color.NRGBA{55, 70, 74, 255}
	case theme.ColorNamePrimary:
		light, dark = color.NRGBA{0, 106, 96, 255}, color.NRGBA{107, 218, 200, 255}
	case theme.ColorNameBackground:
		light, dark = color.NRGBA{244, 246, 249, 255}, color.NRGBA{19, 27, 30, 255}
	case theme.ColorNameDisabledButton:
		light, dark = color.NRGBA{232, 237, 241, 255}, color.NRGBA{36, 47, 51, 255}
	case theme.ColorNameDisabled:
		light, dark = color.NRGBA{108, 124, 134, 255}, color.NRGBA{139, 158, 162, 255}
	case theme.ColorNamePlaceHolder:
		light, dark = color.NRGBA{83, 101, 111, 255}, color.NRGBA{169, 190, 192, 255}
	case theme.ColorNameButton:
		light, dark = color.NRGBA{231, 237, 242, 255}, color.NRGBA{42, 56, 60, 255}
	case theme.ColorNameInputBackground:
		light, dark = color.NRGBA{255, 255, 255, 255}, color.NRGBA{25, 34, 37, 255}
	case theme.ColorNameInputBorder:
		light, dark = color.NRGBA{196, 209, 216, 255}, color.NRGBA{68, 86, 92, 255}
	case theme.ColorNameOverlayBackground, theme.ColorNameMenuBackground:
		light, dark = color.NRGBA{250, 252, 253, 255}, color.NRGBA{27, 37, 40, 255}
	case theme.ColorNameHover:
		light, dark = color.NRGBA{0, 106, 96, 18}, color.NRGBA{107, 218, 200, 24}
	case theme.ColorNameFocus:
		light, dark = color.NRGBA{0, 106, 96, 90}, color.NRGBA{107, 218, 200, 90}
	case theme.ColorNameSelection:
		light, dark = color.NRGBA{0, 106, 96, 48}, color.NRGBA{107, 218, 200, 56}
	case theme.ColorNameError:
		light, dark = color.NRGBA{186, 26, 26, 255}, color.NRGBA{255, 138, 128, 255}
	case theme.ColorNameWarning:
		light, dark = color.NRGBA{154, 85, 0, 255}, color.NRGBA{255, 193, 94, 255}
	case theme.ColorNameSuccess:
		light, dark = color.NRGBA{0, 110, 72, 255}, color.NRGBA{98, 222, 168, 255}
	case panel:
		light, dark = color.NRGBA{255, 255, 255, 255}, color.NRGBA{31, 42, 45, 255}
	case selected:
		light, dark = color.NRGBA{218, 244, 237, 255}, color.NRGBA{13, 72, 65, 255}
	case surfaceWarn:
		light, dark = color.NRGBA{254, 243, 218, 255}, color.NRGBA{64, 48, 18, 255}
	case surfaceErr:
		light, dark = color.NRGBA{253, 232, 232, 255}, color.NRGBA{66, 28, 30, 255}
	default:
		return p.Theme.Color(name, variant)
	}
	if variant == theme.VariantDark {
		return dark
	}
	return light
}

func (p palette) Size(name fyne.ThemeSizeName) float32 {
	switch name {
	case theme.SizeNameButtonRadius, theme.SizeNameInputRadius:
		return 8
	case theme.SizeNameDialogRadius:
		return 16
	}
	return p.Theme.Size(name)
}

func heading(text string) *widget.Label {
	l := widget.NewLabelWithStyle(text, fyne.TextAlignLeading, fyne.TextStyle{Bold: true})
	l.SizeName = theme.SizeNameHeadingText
	return l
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

func kvRow(key string, value fyne.CanvasObject) fyne.CanvasObject {
	k := widget.NewLabel(key)
	k.TextStyle.Bold = true
	return container.NewBorder(nil, nil, k, nil, value)
}

func pad(x, y float32, o fyne.CanvasObject) *fyne.Container {
	return container.New(layout.NewCustomPaddedLayout(y, y, x, x), o)
}

func action(label string, res fyne.Resource, fn func()) *widget.Button {
	b := widget.NewButtonWithIcon(label, res, fn)
	b.Alignment = widget.ButtonAlignLeading
	b.Importance = widget.LowImportance
	return b
}

func (c *client) newCopyButton(label string, value func() string) *widget.Button {
	var seq uint64
	var btn *widget.Button
	btn = widget.NewButtonWithIcon(label, theme.ContentCopyIcon(), func() {
		c.app.Clipboard().SetContent(value())
		seq++
		id := seq
		btn.SetIcon(theme.ConfirmIcon())
		if label != "" {
			btn.SetText(c.T("action.copied"))
		}
		time.AfterFunc(1500*time.Millisecond, func() {
			fyne.Do(func() {
				if seq != id {
					return
				}
				btn.SetIcon(theme.ContentCopyIcon())
				if label != "" {
					btn.SetText(label)
				}
			})
		})
	})
	btn.Importance = widget.LowImportance
	return btn
}

func (c *client) copyAndExport(copyLabel, exportLabel, filename string, value func() string) fyne.CanvasObject {
	copyButton := c.newCopyButton(copyLabel, value)
	export := widget.NewButtonWithIcon(exportLabel, theme.DocumentSaveIcon(), func() {
		c.export(filename, []byte(value()))
	})
	if c.mobile {
		return container.New(layout.NewRowWrapLayout(), copyButton, export)
	}
	return container.NewGridWithColumns(2, copyButton, export)
}

func (c *client) brand(size float32) fyne.CanvasObject {
	image := canvas.NewImageFromResource(c.app.Icon())
	image.FillMode = canvas.ImageFillContain
	image.SetMinSize(fyne.NewSquareSize(size))
	return container.NewCenter(image)
}

// themedCard renders a rounded surface whose color updates automatically on theme changes.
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

func (c *themedCard) SetBackground(bg fyne.ThemeColorName) {
	if c.bg == bg {
		return
	}
	c.bg = bg
	c.Refresh()
}

func (c *themedCard) CreateRenderer() fyne.WidgetRenderer {
	rect := canvas.NewRectangle(theme.Color(c.bg))
	rect.CornerRadius = c.radius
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

// Keep native button focus and keyboard handling while allowing the title to
// use the space left by the trailing value, including for long network names.
type rowButton struct {
	widget.Button
	title string
}

func (b *rowButton) AccessibilityLabel() string { return b.title }
func (b *rowButton) Cursor() desktop.Cursor     { return desktop.PointerCursor }

func newRow(title string, icon fyne.Resource, trailing fyne.CanvasObject, current bool, tap func()) fyne.CanvasObject {
	btn := &rowButton{title: title}
	btn.Icon, btn.Alignment, btn.Importance, btn.OnTapped = icon, widget.ButtonAlignLeading, widget.LowImportance, tap
	btn.ExtendBaseWidget(btn)
	label := widget.NewLabelWithStyle(title, fyne.TextAlignLeading, fyne.TextStyle{Bold: current})
	label.Truncation = fyne.TextTruncateEllipsis
	inset := theme.IconInlineSize() + theme.InnerPadding()
	text := container.New(layout.NewCustomPaddedLayout(6, 6, inset, 8),
		container.NewBorder(nil, nil, nil, trailing, label))
	row := container.NewStack(btn, text)
	if current {
		return newThemedCard(selected, 10, 0, 0, row)
	}
	return row
}

type maxWidthLayout struct {
	max float32
}

func (l maxWidthLayout) Layout(objects []fyne.CanvasObject, size fyne.Size) {
	w := min(size.Width, l.max)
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
