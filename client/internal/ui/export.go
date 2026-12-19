package ui

import (
	"errors"
	"io"
	"time"

	"gopkg.d7z.net/waysplice/client/internal/platform"
	"gopkg.d7z.net/waysplice/client/internal/profile"
	"gopkg.d7z.net/waysplice/client/internal/workspace"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
)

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
	export := widget.NewButtonWithIcon(exportLabel, theme.DocumentSaveIcon(), nil)
	export.OnTapped = func() {
		c.export(filename, []byte(value()), false, func() {
			export.Disable()
			export.SetText(c.T("export.success"))
			time.AfterFunc(1500*time.Millisecond, func() { fyne.Do(func() { export.SetText(exportLabel); export.Enable() }) })
		})
	}
	return container.New(&actionLayout{equal: true}, copyButton, export)
}

func (c *client) exportProfile(rec profile.Record) {
	options := widget.NewRadioGroup([]string{c.T("export.yaml"), c.T("export.archive")}, nil)
	options.Required = true
	options.SetSelected(options.Options[0])
	warning := bodyText(c.T("export.secret"))
	if rec.Locked() {
		warning.SetText(c.T("export.encrypted"))
	}
	warning.Importance = widget.WarningImportance
	warning.Hide()
	d := c.newDialog(c.T("export.title"), c.T("action.save"), container.NewVBox(options, warning))
	options.OnChanged = func(string) {
		if options.Selected == options.Options[1] {
			warning.Show()
			d.submit.SetText(c.T("export.withKey"))
		} else {
			warning.Hide()
			d.submit.SetText(c.T("action.save"))
		}
		d.reflow()
	}
	d.submit.OnTapped = func() {
		d.close()
		p := rec.Deployment()
		if options.Selected == options.Options[1] {
			c.prepareExport(workspace.PortableName(rec.Name)+".waysplice", true, p.ExportArchive)
		} else {
			c.prepareExport("node.yml", false, p.ExportYAML)
		}
	}
	d.show()
}

func (c *client) prepareExport(name string, private bool, build func() ([]byte, error)) {
	if c.busy {
		return
	}
	page := c.page
	c.setBusy(true)
	go func() {
		data, err := build()
		fyne.Do(func() {
			c.setBusy(false)
			if c.page == page && err == nil {
				c.saveFile(name, data, private)
				return
			}
			clear(data)
			if c.page == page {
				c.details(c.T("export.failed"), bodyText(c.Explain(err)))
			}
		})
	}()
}

// saveFile takes ownership of data until cancellation or the last write.
func (c *client) saveFile(name string, data []byte, private bool) {
	c.export(name, data, private, func() { c.showFeedback("export.success") })
}

func (c *client) export(filename string, data []byte, private bool, saved func()) {
	d := dialog.NewFileSave(func(out fyne.URIWriteCloser, err error) {
		if err != nil || out == nil {
			clear(data)
			if err != nil {
				c.details(c.T("export.failed"), bodyText(c.Explain(err)))
			}
			return
		}
		c.setBusy(true)
		go func() {
			err := writeExport(out, data, private)
			fyne.Do(func() {
				c.setBusy(false)
				if err != nil {
					c.details(c.T("export.failed"), bodyText(c.Explain(err)))
					return
				}
				saved()
			})
		}()
	}, c.window)
	d.SetTitleText(c.T("action.save"))
	d.SetConfirmText(c.T("action.save"))
	d.SetDismissText(c.T("action.cancel"))
	d.SetFileName(filename)
	c.showFileDialog(d)
}

func writeExport(out fyne.URIWriteCloser, data []byte, private bool) error {
	defer clear(data)
	if private && out.URI().Scheme() == "file" {
		if err := platform.RestrictExport(out.URI().Path()); err != nil {
			return errors.Join(err, out.Close())
		}
	}
	n, err := out.Write(data)
	if n != len(data) && err == nil {
		err = io.ErrShortWrite
	}
	return errors.Join(err, out.Close())
}
