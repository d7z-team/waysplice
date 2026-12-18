package ui

import (
	"image"
	"image/color"
	"image/draw"
	"math"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/driver/desktop"
	"fyne.io/fyne/v2/driver/mobile"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
)

type connectionCard struct {
	widget.DisableableWidget
	body           fyne.CanvasObject
	status, action *widget.Label
	activate       func()
	hover, focus   bool
	layer          *canvas.Rectangle
	wave           *canvas.Raster
	animation      *fyne.Animation
	pixels         *image.RGBA
	progress       float32
	static         bool
	origin         fyne.Position
	pressedAction  string
	cancelled      bool
	lastTap        time.Time
}

func (b *connectionCard) AccessibilityRole() fyne.AccessibleRole { return fyne.AccessibleRoleButton }

func (b *connectionCard) AccessibilityLabel() string { return b.status.Text + ", " + b.action.Text }

func (b *connectionCard) Cursor() desktop.Cursor {
	if b.Disabled() {
		return desktop.DefaultCursor
	}
	return desktop.PointerCursor
}

func (b *connectionCard) FocusGained()                { b.focus = true; b.Refresh() }
func (b *connectionCard) FocusLost()                  { b.focus = false; b.Refresh() }
func (b *connectionCard) MouseIn(*desktop.MouseEvent) { b.hover = true; b.Refresh() }
func (b *connectionCard) MouseOut() {
	b.hover = false
	b.cancelPress()
	b.Refresh()
}

func (b *connectionCard) MouseDown(e *desktop.MouseEvent) {
	if e.Button == desktop.MouseButtonPrimary {
		b.press(e.Position)
	}
}

func (b *connectionCard) MouseMoved(e *desktop.MouseEvent) { b.move(e.Position) }
func (b *connectionCard) MouseUp(e *desktop.MouseEvent)    { b.move(e.Position) }
func (b *connectionCard) TouchDown(e *mobile.TouchEvent)   { b.press(e.Position) }
func (b *connectionCard) TouchMoved(e *mobile.TouchEvent)  { b.move(e.Position) }
func (b *connectionCard) TouchUp(e *mobile.TouchEvent)     { b.move(e.Position) }
func (b *connectionCard) TouchCancel(*mobile.TouchEvent)   { b.cancelPress() }
func (b *connectionCard) TypedRune(rune)                   {}

func (b *connectionCard) TypedKey(e *fyne.KeyEvent) {
	switch e.Name {
	case fyne.KeySpace, fyne.KeyReturn, fyne.KeyEnter:
		b.press(fyne.NewPos(b.Size().Width/2, b.Size().Height/2))
		b.Tapped(nil)
	}
}

// A session update can change the action between pointer down and release.
func (b *connectionCard) Tapped(*fyne.PointEvent) {
	action, cancelled := b.pressedAction, b.cancelled
	b.pressedAction, b.cancelled = "", false
	if cancelled || b.Disabled() || time.Since(b.lastTap) < canvas.DurationStandard || (action != "" && action != b.action.Text) {
		return
	}
	b.lastTap = time.Now()
	b.activate()
}

func (b *connectionCard) press(pos fyne.Position) {
	b.cancelled = b.Disabled() || time.Since(b.lastTap) < canvas.DurationStandard
	if b.cancelled {
		return
	}
	b.pressedAction = b.action.Text
	b.origin = pos
	b.animation.Stop()
	b.static = !animationsEnabled()
	b.progress = 0
	b.wave.Show()
	b.wave.Refresh()
	b.animation.Start()
}

// Observe movement without taking drags away from the surrounding scroll view.
func (b *connectionCard) move(pos fyne.Position) {
	if b.pressedAction != "" && math.Hypot(float64(pos.X-b.origin.X), float64(pos.Y-b.origin.Y)) > float64(dp(8)) {
		b.cancelPress()
	}
}

func (b *connectionCard) cancelPress() {
	if b.pressedAction == "" {
		return
	}
	b.pressedAction, b.cancelled = "", true
	b.animation.Stop()
	b.wave.Hide()
}

func (b *connectionCard) CreateRenderer() fyne.WidgetRenderer {
	b.layer = canvas.NewRectangle(color.Transparent)
	b.layer.CornerRadius = dp(16)
	b.wave = canvas.NewRaster(b.ripple)
	b.wave.Hide()
	b.animation = fyne.NewAnimation(canvas.DurationStandard, func(t float32) {
		if t == 1 {
			b.wave.Hide()
		} else if !b.static {
			b.progress = t
			b.wave.Refresh()
		}
	})
	b.animation.Curve = fyne.AnimationLinear
	return widget.NewSimpleRenderer(newThemedCard(panel, 16, 0, 0, container.NewStack(b.layer, b.wave, b.body)))
}

func (b *connectionCard) ripple(w, h int) image.Image {
	bounds := image.Rect(0, 0, w, h)
	if b.pixels == nil || b.pixels.Bounds() != bounds {
		b.pixels = image.NewRGBA(bounds)
	} else {
		clear(b.pixels.Pix)
	}
	size := b.Size()
	if size.IsZero() {
		return b.pixels
	}
	width, height := float64(w), float64(h)
	x, y := width*float64(b.origin.X/size.Width), height*float64(b.origin.Y/size.Height)
	radius := math.Hypot(max(x, width-x), max(y, height-y))
	if !b.static {
		radius *= float64(fyne.AnimationEaseOut(b.progress))
	}
	corner := width * float64(b.layer.CornerRadius/size.Width)
	ink := color.NRGBAModel.Convert(theme.Color(theme.ColorNamePressed)).(color.NRGBA)
	ink.A = uint8(float32(ink.A) * (1 - b.progress))
	fill := image.NewUniform(ink)
	// Intersect the ripple with the rounded corners one scanline at a time.
	for row := 0; row < h; row++ {
		py := float64(row) + 0.5
		dy := py - y
		if math.Abs(dy) > radius {
			continue
		}
		half := math.Sqrt(radius*radius - dy*dy)
		edge := max(0, corner-min(py, height-py))
		inset := corner - math.Sqrt(corner*corner-edge*edge)
		left, right := int(max(inset, x-half)+0.5), int(min(width-inset, x+half)+0.5)
		if left < right {
			draw.Draw(b.pixels, image.Rect(left, row, right, row+1), fill, image.Point{}, draw.Src)
		}
	}
	return b.pixels
}

func (b *connectionCard) Refresh() {
	if b.layer != nil {
		b.layer.StrokeWidth = 0
		b.layer.FillColor = color.Transparent
		if b.hover && !b.Disabled() {
			b.layer.FillColor = theme.Color(theme.ColorNameHover)
		}
		if b.focus && !b.Disabled() {
			b.layer.StrokeWidth = dp(2)
			b.layer.StrokeColor = theme.Color(theme.ColorNamePrimary)
		}
	}
	b.DisableableWidget.Refresh()
}
