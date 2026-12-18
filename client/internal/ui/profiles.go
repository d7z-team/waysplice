package ui

import (
	"context"
	"errors"
	"io"
	"slices"
	"strings"

	"gopkg.d7z.net/waysplice/client/internal/platform"
	"gopkg.d7z.net/waysplice/client/internal/profile"
	"gopkg.d7z.net/waysplice/service"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/storage"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
)

func (c *client) manageNetwork(anchor fyne.CanvasObject) {
	if c.busy || c.update.State == platform.Stopping {
		return
	}
	rec, ok := c.viewedRecord()
	if !ok {
		return
	}
	isActive := c.cancel != nil && c.activeID == rec.ID
	delLabel := c.T("network.delete")
	if isActive {
		delLabel = c.T("network.disconnectFirst")
	}

	if !c.mobile && anchor != nil {
		items := []*fyne.MenuItem{
			fyne.NewMenuItem(c.T("network.rename"), func() { c.renameNetwork(rec) }),
		}
		if len(rec.CSR) == 0 {
			items = append(items, fyne.NewMenuItem(c.T("action.replace"), func() { c.importFile(&rec) }))
		}
		delItem := fyne.NewMenuItem(delLabel, func() { c.deleteNetwork(rec) })
		delItem.Disabled = isActive
		items = append(items, fyne.NewMenuItemSeparator(), delItem)

		pop := widget.NewPopUpMenu(fyne.NewMenu("", items...), c.window.Canvas())
		pop.OnDismiss = func() { pop.Hide(); c.applyPendingLanguage() }
		pos := fyne.CurrentApp().Driver().AbsolutePositionForObject(anchor)
		pop.ShowAtPosition(fyne.NewPos(pos.X+anchor.Size().Width-pop.MinSize().Width, pos.Y+anchor.Size().Height+4))
		return
	}

	actions := container.NewVBox()
	d := dialog.NewCustom(c.T("network.manage"), c.T("action.close"), actions, c.window)
	actions.Add(action(c.T("network.rename"), theme.DocumentIcon(), func() {
		d.Hide()
		c.renameNetwork(rec)
	}))
	if len(rec.CSR) == 0 {
		actions.Add(action(c.T("action.replace"), theme.FolderOpenIcon(), func() { d.Hide(); c.importFile(&rec) }))
	}
	del := action(delLabel, theme.DeleteIcon(), func() {
		d.Hide()
		c.deleteNetwork(rec)
	})
	if isActive {
		del.Disable()
	}
	actions.Add(del)
	d.Resize(fyne.NewSize(min(340, c.dialogSize(0).Width), d.MinSize().Height))
	c.showDialog(d)
}

func (c *client) validateNetworkName(name *widget.Entry, submit *widget.Button) {
	name.Validator = func(value string) error {
		if !profile.ValidName(strings.TrimSpace(value)) {
			return errors.New(c.T("error.name"))
		}
		return nil
	}
	name.OnChanged = func(value string) {
		if name.Validator(value) != nil {
			submit.Disable()
		} else {
			submit.Enable()
		}
	}
	name.OnChanged(name.Text)
}

func (c *client) renameNetwork(rec profile.Record) {
	name := widget.NewEntry()
	name.SetText(rec.Name)
	body := container.NewVBox(widget.NewLabel(c.T("network.name")), name)
	d := c.newEditDialog(c.T("network.rename"), c.T("action.save"), body)
	d.submit.OnTapped = func() {
		rec.Name = strings.TrimSpace(name.Text)
		d.Hide()
		c.save(rec, false)
	}
	c.validateNetworkName(name, d.submit)
	c.fitDialog(d, d.scroll)
	c.showDialog(d)
	c.window.Canvas().Focus(name)
}

func (c *client) deleteNetwork(rec profile.Record) {
	if c.cancel != nil && c.activeID == rec.ID {
		return
	}
	message := container.NewVScroll(bodyText(c.T("network.deleteWarning", rec.Name)))
	d := dialog.NewCustomConfirm(c.T("network.delete"), c.T("action.delete"), c.T("action.cancel"), message, func(ok bool) {
		if !ok || c.busy || c.activeID == rec.ID {
			return
		}
		if err := c.store.Delete(rec.ID); err != nil {
			c.details(c.T("network.deleteFailed"), bodyText(c.Explain(err)))
			return
		}
		_, idx, found := c.recordByID(rec.ID)
		if !found {
			return
		}
		c.records = slices.Delete(c.records, idx, idx+1)
		nextID := ""
		if len(c.records) > 0 {
			nextID = c.records[min(idx, len(c.records)-1)].ID
		}
		if c.eventsID == rec.ID {
			c.failure = nil
			c.eventsID = ""
			c.events = nil
		}
		c.selectNetwork(nextID)
	}, c.window)
	d.SetConfirmImportance(widget.DangerImportance)
	c.fitDialog(d, message)
	c.showDialog(d)
}

func (c *client) newRequest() {
	if c.busy || c.update.State == platform.Stopping {
		return
	}
	name := widget.NewEntry()
	name.SetPlaceHolder(c.T("network.example"))
	algorithms := []string{"ed25519", "p256", "rsa", "ml-dsa-44", "ml-dsa-65", "ml-dsa-87"}
	keyOptions := slices.Clone(algorithms)
	keyOptions[0] = c.T("request.recommended", algorithms[0])
	for i, algorithm := range algorithms {
		if strings.HasPrefix(algorithm, "ml-dsa-") {
			keyOptions[i] = c.T("request.postQuantum", algorithm)
		}
	}
	key := widget.NewSelect(keyOptions, nil)
	key.SetSelected(keyOptions[0])

	errLabel := bodyText("")
	errLabel.Importance = widget.DangerImportance
	errLabel.Hide()

	form := container.NewVBox(
		widget.NewLabel(c.T("network.name")),
		name,
		widget.NewLabel(c.T("request.algorithm")),
		key,
		errLabel,
	)
	d := c.newEditDialog(c.T("request.new"), c.T("action.create"), form)
	d.submit.OnTapped = func() {
		index := key.SelectedIndex()
		if index < 0 {
			return
		}
		network, algorithm := name.Text, algorithms[index]
		c.prepareRecord(d, errLabel, c.T("error.requestFailed"), func() (profile.Record, error) {
			return profile.NewRequest(network, algorithm)
		}, name, key)
	}
	c.validateNetworkName(name, d.submit)
	c.fitDialog(d, d.scroll)
	c.showDialog(d)
	c.window.Canvas().Focus(name)
}

// Capture form values on the UI thread before starting expensive key generation or validation.
func (c *client) prepareRecord(d *editDialog, failure *widget.Label, message string, prepare func() (profile.Record, error), controls ...fyne.Disableable) {
	if c.busy || c.update.State == platform.Stopping {
		return
	}
	failure.Hide()
	c.setBusy(true)
	controls = append(controls, d.submit, d.cancel)
	for _, control := range controls {
		control.Disable()
	}
	go func() {
		rec, err := prepare()
		fyne.Do(func() {
			if !d.closed && err == nil {
				d.Hide()
				c.save(rec, false)
				return
			}
			c.setBusy(false)
			if d.closed {
				return
			}
			for _, control := range controls {
				control.Enable()
			}
			failure.SetText(message + "\n" + c.Explain(err))
			failure.Show()
			c.fitDialog(d, d.scroll)
			d.scroll.ScrollToBottom()
		})
	}()
}

func (c *client) importFile(previous *profile.Record) {
	if c.busy || c.update.State == platform.Stopping {
		return
	}
	picker := dialog.NewFileOpen(func(reader fyne.URIReadCloser, err error) {
		if err != nil {
			c.details(c.T("import.openFailed"), bodyText(c.Explain(err)))
			return
		}
		if reader == nil {
			return
		}
		c.setBusy(true)
		go func() {
			rec, err := profile.Import(context.Background(), reader, previous)
			_ = reader.Close()
			fyne.Do(func() {
				c.setBusy(false)
				if err != nil {
					c.details(c.T("import.failed"), bodyText(c.Explain(err)))
					return
				}
				c.confirmImport(rec, previous != nil && len(previous.CSR) == 0)
			})
		}()
	}, c.window)
	// Android document providers may not assign a MIME type to .waysplice files.
	if !c.mobile {
		picker.SetFilter(storage.NewExtensionFileFilter([]string{".waysplice", ".zip"}))
	}
	picker.SetTitleText(c.T("network.import"))
	picker.SetConfirmText(c.T("action.open"))
	picker.SetDismissText(c.T("action.cancel"))
	picker.Resize(c.dialogSize(0))
	c.showDialog(picker)
}

func (c *client) confirmImport(rec profile.Record, replacement bool) {
	title := c.T("import.check")
	view := container.NewVBox(bodyText(c.routeScope(rec)))
	name := widget.NewEntry()
	name.SetText(rec.Name)
	if replacement {
		title = c.T("import.replace")
	} else {
		view.Add(widget.NewLabel(c.T("import.name")))
		view.Add(name)
		view.Add(c.fingerprint(c.T("identity.root"), rec.Info.Root))
	}
	view.Add(c.identityFields(rec))
	if rec.Profile.Mode == service.ModeForward {
		for _, rule := range rec.Profile.Forwards {
			view.Add(c.forwardLabel(rule))
		}
		view.Add(widget.NewLabel(c.T("network.subnets")))
	} else {
		view.Add(widget.NewLabel(c.T("network.routes")))
	}
	view.Add(c.routeListView(rec))
	d := c.newEditDialog(title, c.T("import.confirm"), view)
	d.submit.OnTapped = func() {
		if c.busy || c.update.State == platform.Stopping {
			return
		}
		rec.Name = strings.TrimSpace(name.Text)
		d.Hide()
		c.save(rec, replacement && c.cancel != nil && c.activeID == rec.ID)
	}
	if !replacement {
		c.validateNetworkName(name, d.submit)
	}
	c.fitDialog(d, d.scroll)
	c.showDialog(d)
}

func (c *client) save(rec profile.Record, reload bool) {
	c.setBusy(true)
	persist := func() {
		err := c.store.Save(rec)
		fyne.Do(func() {
			c.setBusy(false)
			if err != nil {
				if reload {
					c.stop(nil)
				}
				c.details(c.T("network.saveFailed"), bodyText(c.Explain(err)))
				return
			}
			previous, i, found := c.recordByID(rec.ID)
			reconnect := found && previous.RequiresReconnect(rec)
			if found {
				c.records[i] = rec
				if c.eventsID == rec.ID && (reconnect || !slices.Equal(previous.Profile.Grant, rec.Profile.Grant) || !slices.Equal(previous.Profile.Node, rec.Profile.Node)) {
					c.failure = nil
				}
			} else {
				c.records = append(c.records, rec)
			}
			c.sortRecords()
			if reconnect && c.cancel != nil && c.activeID == rec.ID && c.update.State != platform.Stopping {
				c.stop(func() {
					c.selectNetwork(rec.ID)
					c.start(rec)
				})
			} else {
				c.selectNetwork(rec.ID)
			}
		})
	}
	if !reload {
		go persist()
		return
	}
	c.send(platform.Request{Node: rec.Profile.Node, Grant: rec.Profile.Grant}, func(_ platform.Result, err error) {
		if err != nil {
			c.setBusy(false)
			c.details(c.T("import.replaceFailed"), bodyText(c.Explain(err)))
			return
		}
		go persist()
	})
}

func (c *client) export(filename string, data []byte) {
	d := dialog.NewFileSave(func(out fyne.URIWriteCloser, err error) {
		if err != nil {
			c.details(c.T("export.failed"), bodyText(c.Explain(err)))
			return
		}
		if out == nil {
			return
		}
		n, err := out.Write(data)
		if n != len(data) && err == nil {
			err = io.ErrShortWrite
		}
		if err = errors.Join(err, out.Close()); err != nil {
			c.details(c.T("export.failed"), bodyText(c.Explain(err)))
			return
		}
		c.details(c.T("export.success"), bodyText(c.T("export.saved", out.URI().Name())))
	}, c.window)
	d.SetTitleText(c.T("action.save"))
	d.SetConfirmText(c.T("action.save"))
	d.SetDismissText(c.T("action.cancel"))
	d.SetFileName(filename)
	d.Resize(c.dialogSize(0))
	c.showDialog(d)
}
