package ui

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"gopkg.d7z.net/waysplice/client/internal/platform"
	"gopkg.d7z.net/waysplice/client/internal/profile"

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

	items := []*fyne.MenuItem{
		fyne.NewMenuItemWithIcon(c.T("network.rename"), theme.DocumentCreateIcon(), func() { c.renameNetwork(rec) }),
	}
	if len(rec.CSR) == 0 {
		items = append(items,
			fyne.NewMenuItemWithIcon(c.T("action.update"), theme.FolderOpenIcon(), func() { c.importFile(&rec, true) }),
			fyne.NewMenuItemWithIcon(c.T("export.title"), theme.DocumentSaveIcon(), func() { c.exportProfile(rec) }),
			fyne.NewMenuItemWithIcon(c.T("action.replace"), theme.FolderOpenIcon(), func() { c.importFile(&rec, false) }),
		)
	}
	del := fyne.NewMenuItemWithIcon(delLabel, theme.DeleteIcon(), func() { c.deleteNetwork(rec) })
	del.Disabled = isActive
	c.showMenu(anchor, append(items, fyne.NewMenuItemSeparator(), del), false)
}

func (c *client) validateNetworkName(name *formEntry, submit *widget.Button, previous string) {
	name.Validator = func(value string) error {
		if !profile.ValidName(strings.TrimSpace(value)) {
			return errors.New(c.T("error.name"))
		}
		return nil
	}
	name.OnChanged = func(value string) {
		if strings.TrimSpace(value) == previous || name.Validator(value) != nil {
			submit.Disable()
		} else {
			submit.Enable()
		}
	}
	name.OnChanged(name.Text)
}

func (c *client) renameNetwork(rec profile.Record) {
	name := newFormEntry()
	name.SetText(rec.Name)
	failure := bodyText("")
	failure.Importance = widget.DangerImportance
	failure.Hide()
	body := container.NewVBox(widget.NewLabel(c.T("network.name")), name, failure)
	d := c.newDialog(c.T("network.rename"), c.T("action.save"), body)
	d.submit.OnTapped = func() {
		rec.Name = strings.TrimSpace(name.Text)
		c.saveForm(d, failure, c.T("network.saveFailed"), func() (profile.Record, error) { return rec, nil }, name)
	}
	c.validateNetworkName(name, d.submit, rec.Name)
	d.show()
	c.window.Canvas().Focus(name)
}

func (c *client) deleteNetwork(rec profile.Record) {
	if c.cancel != nil && c.activeID == rec.ID {
		return
	}
	d := c.newDialog(c.T("network.delete"), c.T("action.delete"), bodyText(c.T("network.deleteWarning", rec.Name)))
	d.destructive = true
	d.submit.OnTapped = func() {
		d.close()
		if c.busy || c.activeID == rec.ID {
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
		if c.history.networkID == rec.ID {
			c.history = sessionHistory{}
		}
		c.selectNetwork(nextID)
	}
	d.show()
}

func (c *client) newRequest() {
	if c.busy || c.update.State == platform.Stopping {
		return
	}
	name := newFormEntry()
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
	d := c.newDialog(c.T("request.new"), c.T("action.create"), form)
	d.submit.OnTapped = func() {
		index := key.SelectedIndex()
		if index < 0 {
			return
		}
		network, algorithm := name.Text, algorithms[index]
		c.saveForm(d, errLabel, c.T("error.requestFailed"), func() (profile.Record, error) {
			return profile.NewRequest(network, algorithm)
		}, name, key)
	}
	c.validateNetworkName(name, d.submit, "")
	d.show()
	c.window.Canvas().Focus(name)
}

// Capture form values on the UI thread before starting expensive key generation or validation.
func (c *client) saveForm(d *modal, failure *widget.Label, message string, prepare func() (profile.Record, error), controls ...fyne.Disableable) {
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
		if err == nil {
			err = c.store.Save(rec)
		}
		fyne.Do(func() {
			if !d.closed && err == nil {
				d.close()
				c.recordSaved(rec)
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
			d.reflow()
			d.scroll.ScrollToBottom()
		})
	}()
}

func (c *client) importFile(previous *profile.Record, update bool) {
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
			var rec profile.Record
			var err error
			if update {
				rec, err = previous.Update(context.Background(), reader)
			} else {
				rec, err = profile.Import(context.Background(), reader, previous)
			}
			_ = reader.Close()
			fyne.Do(func() {
				c.setBusy(false)
				if err != nil {
					c.details(c.T("import.failed"), bodyText(c.Explain(err)))
					return
				}
				c.confirmImport(rec, previous, update)
			})
		}()
	}, c.window)
	// Android document providers may not assign a MIME type to .waysplice files.
	if !c.mobile {
		ext := []string{".waysplice", ".zip"}
		if update {
			ext = append(ext, ".yml", ".yaml")
		}
		picker.SetFilter(storage.NewExtensionFileFilter(ext))
	}
	picker.SetTitleText(c.T("network.import"))
	picker.SetConfirmText(c.T("action.open"))
	picker.SetDismissText(c.T("action.cancel"))
	c.showFileDialog(picker)
}

func (c *client) saveFailed(err error) {
	defer c.setBusy(false)
	if e := c.page; e != nil && e.submit != nil {
		e.scroll.Show()
		e.cancel.Enable()
		e.undo.Enable()
		e.submit.Enable()
		e.fail(c.Explain(err))
		return
	}
	c.details(c.T("network.saveFailed"), bodyText(c.Explain(err)))
}

func (c *client) applyAndSave(rec profile.Record) {
	previous, _, found := c.recordByID(rec.ID)
	session := c.commands
	change := profile.SaveOnly
	if found && c.cancel != nil && rec.ID == c.activeID {
		change = previous.ChangeTo(rec)
	}
	var update, restore platform.Request
	switch change {
	case profile.ApplyFirewall:
		update.Firewall, restore.Firewall = rec.Filter(), previous.Filter()
	case profile.ApplyPaths:
		update.Paths, restore.Paths = new(rec.Paths()), new(previous.Paths())
	case profile.ReplaceCertificates:
		update.Node, update.Grant = rec.Profile.Node, rec.Profile.Grant
		restore.Node, restore.Grant = previous.Profile.Node, previous.Profile.Grant
	}
	live := change != profile.SaveOnly && change != profile.Reconnect
	finish := func(err error) {
		active := session != nil && session == c.commands && c.activeID == rec.ID
		if err == nil {
			c.recordSaved(rec)
			if active && change == profile.Reconnect && c.update.State != platform.Stopping {
				c.stop(func() { c.start(rec, true) })
			}
			return
		}
		if !live || !active {
			c.saveFailed(err)
			return
		}
		rollback := func(_ platform.Result, restoreErr error) {
			if restoreErr != nil && session == c.commands {
				c.stop(nil)
				err = errors.Join(err, errors.New(c.T("error.restore")), restoreErr)
			}
			c.saveFailed(err)
		}
		// Disabling a newly enabled firewall requires a restart.
		if change == profile.ApplyFirewall && restore.Firewall == nil {
			rollback(platform.Result{}, errors.New(c.T("error.reconnect")))
			return
		}
		c.send(restore, rollback)
	}
	persist := func() {
		err := c.store.Save(rec)
		fyne.Do(func() { finish(err) })
	}
	if !live {
		go persist()
		return
	}
	c.send(update, func(_ platform.Result, err error) {
		if err != nil {
			c.saveFailed(err)
			return
		}
		go persist()
	})
}

func (c *client) recordSaved(rec profile.Record) {
	if previous, i, ok := c.recordByID(rec.ID); ok {
		c.records[i] = rec
		if c.history.failure != nil && c.history.networkID == rec.ID && previous.ChangeTo(rec) != profile.SaveOnly {
			c.history.failure = nil
		}
	} else {
		c.records = append(c.records, rec)
	}
	if c.page != nil && c.page.parent != nil && c.page.parent.onSaved != nil && rec.ID == c.viewingID {
		parent := c.page.parent
		c.homeDirty = true
		c.popPages(parent)
		for e := parent; e != nil; e = e.parent {
			if e.onSaved != nil {
				e.onSaved(rec)
			}
		}
		started := time.Now()
		c.nav.updateCurrent(rec)
		c.setBusy(false)
		c.nav.scheduleExpiry(started)
	} else {
		c.sortRecords()
		c.popPages(nil)
		c.setBusy(false)
		c.selectNetwork(rec.ID)
	}
	c.showFeedback("action.saved")
}

func (c *client) showFeedback(key string) {
	label := c.feedback
	if c.page != nil {
		label = c.page.feedback
	}
	if label == nil {
		return
	}
	label.SetText(c.T(key))
	label.Show()
	time.AfterFunc(1500*time.Millisecond, func() { fyne.Do(label.Hide) })
}
