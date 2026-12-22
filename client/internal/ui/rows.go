package ui

import (
	"cmp"
	"math"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/driver/desktop"
	"fyne.io/fyne/v2/driver/mobile"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
)

func kvRow(key string, value *widget.Label) *fyne.Container {
	k := bodyText(key)
	k.TextStyle.Bold = true
	return container.New(&pairLayout{}, k, value)
}

type pairedLabel struct {
	row   *fyne.Container
	label *widget.Label
}

func dynamicKVRow(key string) pairedLabel {
	value := bodyText("")
	return pairedLabel{kvRow(key, value), value}
}

func (v pairedLabel) setText(text string) {
	v.setStatus(text, v.label.Importance)
}

func (v pairedLabel) setStatus(text string, importance widget.Importance) {
	if !setLabelStatus(v.label, text, importance) {
		return
	}
	// Wrapped text can change width without invalidating the parent's minimum size.
	if size := v.row.Size(); !size.IsZero() {
		v.row.Layout.Layout(v.row.Objects, size)
	}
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
		var textWidth float32
		for line := range strings.SplitSeq(text.Text, "\n") {
			textWidth = max(textWidth, fyne.MeasureText(line, fontSize, text.TextStyle).Width)
		}
		// Fyne subtracts the padding again, and float32 roundoff can wrap the last glyph.
		widths[i] = float32(math.Ceil(float64(textWidth) + 2*float64(style.Size(theme.SizeNameInnerPadding))))
	}
	l.stacked = size.Width < widths[0]+widths[1]
	switch {
	case l.stacked:
		widths = [2]float32{size.Width, size.Width}
	case l.trailing:
		widths[0] = size.Width - widths[1]
	default:
		widths[1] = size.Width - widths[0]
	}
	var x, y float32
	for i, o := range objects {
		// Wrapping at the previous width can give a single line a multi-line height.
		o.Resize(fyne.NewSize(widths[i], o.Size().Height))
		height := o.MinSize().Height
		o.Resize(fyne.NewSize(widths[i], height))
		if l.stacked {
			o.Move(fyne.NewPos(0, y))
			y += height
		} else {
			o.Move(fyne.NewPos(x, (size.Height-height)/2))
			x += widths[i]
		}
	}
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

func (b *rowButton) withLabel(value *widget.Label) fyne.CanvasObject {
	row, _ := b.summary(value)
	return row
}

func (b *rowButton) addSummaryTo(list *fyne.Container, text string) pairedLabel {
	if len(list.Objects) > 0 {
		list.Add(widget.NewSeparator())
	}
	row, value := b.summary(widget.NewLabel(text))
	list.Add(row)
	return value
}

func (b *rowButton) summary(value *widget.Label) (*fyne.Container, pairedLabel) {
	value.Wrapping = fyne.TextWrapWord
	text := container.New(&pairLayout{trailing: true}, bodyText(b.title), value)
	arrow := container.NewCenter(widget.NewIcon(theme.NavigateNextIcon()))
	inset := theme.IconInlineSize() + theme.InnerPadding()
	content := container.New(layout.NewCustomPaddedLayout(0, 0, inset, dp(8)), container.NewBorder(nil, nil, nil, arrow, text))
	return container.NewStack(b, content), pairedLabel{text, value}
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

func (c *client) compactRow(row *rowButton, lines *fyne.Container) *fyne.Container {
	text := container.NewThemeOverride(lines, compactTextTheme{c.app.Settings().Theme()})
	inset := theme.IconInlineSize() + theme.InnerPadding() + dp(8)
	content := container.New(layout.NewCustomPaddedLayout(dp(3), dp(3), inset, dp(8)), centerY(text))
	return container.NewStack(row, content)
}
