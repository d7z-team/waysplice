package ui

import (
	"context"
	"errors"
	"io/fs"

	"gopkg.d7z.net/waysplice/client/internal/backup"
	"gopkg.d7z.net/waysplice/client/internal/i18n"
	"gopkg.d7z.net/waysplice/client/internal/profile"
	"gopkg.d7z.net/waysplice/internal/limits"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
)

func (c *client) workspaceSettings() fyne.CanvasObject {
	reload := action(c.T("workspace.reload"), theme.ViewRefreshIcon(), func() { c.reloadWorkspace(nil) })
	restore := action(c.T("workspace.import"), theme.FolderOpenIcon(), func() {
		openFile(c, inputPrompt{title: c.T("workspace.import"), extensions: []string{".zip"}}, limits.Backup.Read, func(data []byte) error {
			c.reloadWorkspace(data)
			return nil
		})
	})
	export := action(c.T("workspace.export"), theme.DocumentSaveIcon(), func() {
		if c.busy {
			return
		}
		c.confirm(c.T("workspace.secret"), c.T("workspace.export"), func() {
			dir := c.store.Dir
			c.prepareExport("waysplice-workspace.zip", true, func() ([]byte, error) {
				return backup.Export(context.Background(), dir)
			})
		})
	})
	hint := bodyText(c.T("workspace.disconnect"))
	c.subscribe(func() {
		if c.busy {
			export.Disable()
		} else {
			export.Enable()
		}
		if c.cancel != nil || c.busy {
			reload.Disable()
			restore.Disable()
		} else {
			reload.Enable()
			restore.Enable()
		}
		if c.cancel != nil {
			hint.Show()
		} else {
			hint.Hide()
		}
	})
	dir := bodyText(c.store.Dir)
	dir.Wrapping = fyne.TextWrapBreak
	return container.NewVBox(pad(0, 4, bodyText(c.T("workspace.title"))), card(panel, container.NewVBox(dir, widget.NewSeparator(), reload, restore, export, hint)))
}

func (c *client) reloadWorkspace(data []byte) {
	if c.busy || c.cancel != nil || c.page != nil && c.page.refreshPreferences == nil {
		return
	}
	c.setBusy(true)
	go func() {
		ctx := context.Background()
		var records []profile.Record
		var err error
		if data == nil {
			if !c.signingOnly {
				records, err = c.store.Load(ctx)
			}
		} else {
			records, err = backup.Import(ctx, c.store.Dir, data)
			if errors.Is(err, fs.ErrExist) {
				err = i18n.Problem{Code: "workspace.conflict"}
			}
			clear(data)
		}
		fyne.Do(func() {
			c.setBusy(false)
			if data != nil && err != nil {
				c.details(c.T("import.failed"), bodyText(c.Explain(err)))
				return
			}
			c.popPages(nil)
			if c.signingOnly {
				records = nil
			}
			c.records = records
			c.sortRecords()
			c.history = sessionHistory{}
			c.showHome()
			if err != nil {
				c.details(c.T("network.loadFailed"), bodyText(c.Explain(err)))
			}
		})
	}()
}
