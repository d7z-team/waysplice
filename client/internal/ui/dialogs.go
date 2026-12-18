package ui

import (
	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/widget"
)

func (c *client) showDialog(d dialog.Dialog) {
	d.SetOnClosed(func() { c.applyPendingLanguage() })
	d.Show()
}

func (c *client) dialogSize(maxHeight float32) fyne.Size {
	size := c.window.Canvas().Size()
	w := min(560, size.Width-24)
	h := min(504, size.Height-32)
	if maxHeight > 0 {
		h = min(h, maxHeight)
	}
	return fyne.NewSize(max(240, w), max(164, h))
}

func (c *client) fitDialog(d dialog.Dialog, scroll *container.Scroll) {
	// Wrapped labels only report their final height once the viewport has a width.
	size := c.dialogSize(0)
	d.Resize(size)
	height := scroll.Content.MinSize().Height + size.Height - scroll.Size().Height + 8
	d.Resize(c.dialogSize(height))
}

func (c *client) details(title string, body fyne.CanvasObject) *dialog.CustomDialog {
	scroll := container.NewVScroll(body)
	d := dialog.NewCustom(title, c.T("action.close"), scroll, c.window)
	c.fitDialog(d, scroll)
	c.showDialog(d)
	return d
}

type editDialog struct {
	*dialog.CustomDialog
	scroll         *container.Scroll
	cancel, submit *widget.Button
	closed         bool
}

func (c *client) newEditDialog(title, caption string, body fyne.CanvasObject) *editDialog {
	scroll := container.NewVScroll(body)
	d := &editDialog{CustomDialog: dialog.NewCustomWithoutButtons(title, scroll, c.window), scroll: scroll}
	d.cancel = widget.NewButton(c.T("action.cancel"), d.Hide)
	d.submit = widget.NewButton(caption, nil)
	d.submit.Importance = widget.HighImportance
	c.setDialogButtons(d.CustomDialog, d.cancel, d.submit)
	d.SetOnClosed(func() { d.closed = true })
	return d
}

func (c *client) setDialogButtons(d *dialog.CustomDialog, buttons ...fyne.CanvasObject) {
	// Fyne otherwise gives every button the width of the longest translation.
	d.SetButtons([]fyne.CanvasObject{container.NewHBox(buttons...)})
	if d.MinSize().Width > c.dialogSize(0).Width {
		d.SetButtons([]fyne.CanvasObject{container.NewVBox(buttons...)})
	}
}
