package ui

import (
	"archive/zip"
	"context"
	"errors"
	"io/fs"
	"maps"
	"slices"

	"gopkg.d7z.net/waysplice/client/internal/i18n"
	"gopkg.d7z.net/waysplice/client/internal/issuer"
	"gopkg.d7z.net/waysplice/client/internal/profile"
	"gopkg.d7z.net/waysplice/client/internal/workspace"
	"gopkg.d7z.net/waysplice/internal/limits"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
)

func inspectWorkspace(ctx context.Context, files workspace.Files) ([]profile.Record, error) {
	networks, cas := files.Sub("networks"), files.Sub("authorities")
	if len(files) == 0 || len(networks)+len(cas) != len(files) {
		return nil, zip.ErrFormat
	}
	dirs, err := networks.Directories()
	if err != nil {
		return nil, err
	}
	records := make([]profile.Record, 0, len(dirs))
	for _, name := range slices.Sorted(maps.Keys(dirs)) {
		r, err := profile.ReadNetwork(ctx, name, dirs[name])
		if err != nil {
			return nil, err
		}
		records = append(records, r)
	}
	_, err = issuer.ReadFiles(cas)
	return records, err
}

func exportWorkspace(ctx context.Context, dir string) ([]byte, error) {
	files, err := workspace.Snapshot(dir)
	if err != nil {
		return nil, err
	}
	if _, err = inspectWorkspace(ctx, files); err != nil {
		return nil, err
	}
	return limits.Backup.WriteZIP(files)
}

func importWorkspace(ctx context.Context, dir string, data []byte) ([]profile.Record, error) {
	files, err := workspace.Unzip(data)
	if err != nil {
		return nil, err
	}
	records, err := inspectWorkspace(ctx, files)
	if err != nil {
		return nil, err
	}
	if err = workspace.Restore(dir, files); errors.Is(err, fs.ErrExist) {
		return nil, i18n.Problem{Code: "workspace.conflict"}
	}
	return records, err
}

func (c *client) workspaceSettings() fyne.CanvasObject {
	reload := action(c.T("workspace.reload"), theme.ViewRefreshIcon(), func() { c.reloadWorkspace(nil) })
	restore := action(c.T("workspace.import"), theme.FolderOpenIcon(), func() {
		openFile(c, c.T("workspace.import"), []string{".zip"}, limits.Backup.Read, func(data []byte) error {
			c.reloadWorkspace(data)
			return nil
		})
	})
	backup := action(c.T("workspace.export"), theme.DocumentSaveIcon(), func() {
		if c.busy {
			return
		}
		c.confirm(c.T("workspace.secret"), c.T("workspace.export"), func() {
			c.setBusy(true)
			go func() {
				data, err := exportWorkspace(context.Background(), c.store.Dir)
				fyne.Do(func() {
					c.setBusy(false)
					if err != nil {
						c.details(c.T("export.failed"), bodyText(c.Explain(err)))
						return
					}
					c.saveFile("waysplice-workspace.zip", data, true)
				})
			}()
		})
	})
	hint := bodyText(c.T("workspace.disconnect"))
	c.subscribe(func() {
		if c.busy {
			backup.Disable()
		} else {
			backup.Enable()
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
	return container.NewVBox(pad(0, 4, bodyText(c.T("workspace.title"))), card(panel, container.NewVBox(dir, widget.NewSeparator(), reload, restore, backup, hint)))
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
			records, err = c.store.Load(ctx)
		} else {
			records, err = importWorkspace(ctx, c.store.Dir, data)
			clear(data)
		}
		fyne.Do(func() {
			c.setBusy(false)
			if data != nil && err != nil {
				c.details(c.T("import.failed"), bodyText(c.Explain(err)))
				return
			}
			c.popPages(nil)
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
