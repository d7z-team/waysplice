package ui

import (
	"time"

	"gopkg.d7z.net/waysplice/client/internal/platform"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/driver/desktop"
	"fyne.io/fyne/v2/widget"
)

const prefCloseAction = "close_action"

func (c *client) registerShortcuts() {
	c.window.Canvas().AddShortcut(&desktop.CustomShortcut{KeyName: fyne.KeyI, Modifier: fyne.KeyModifierShortcutDefault}, func(fyne.Shortcut) {
		if c.window.Canvas().Overlays().Top() == nil {
			c.importFile(nil)
		}
	})
	c.window.Canvas().AddShortcut(&desktop.CustomShortcut{KeyName: fyne.KeyN, Modifier: fyne.KeyModifierShortcutDefault}, func(fyne.Shortcut) {
		if c.window.Canvas().Overlays().Top() == nil {
			c.newRequest()
		}
	})
}

func (c *client) handleClose() {
	if c.busy {
		c.details(c.T("action.wait"), bodyText(c.T("close.busy")))
		return
	}
	if c.cancel == nil {
		c.app.Quit()
		return
	}
	if c.closeDialogOpen {
		return
	}
	canHide := c.tray != nil && trayAvailable()
	if canHide {
		switch c.app.Preferences().String(prefCloseAction) {
		case "tray":
			c.window.Hide()
			return
		case "quit":
			c.stop(c.app.Quit)
			return
		}
	}
	c.closeDialogOpen = true
	activeName := c.activeNetworkName()
	remember := widget.NewCheck(c.T("close.remember"), nil)
	message := c.T("close.ask", activeName)
	if !canHide {
		message = c.T("close.noTray", activeName)
		remember.Hide()
	}
	content := container.NewVBox(bodyText(message), remember)
	scroll := container.NewVScroll(content)
	d := dialog.NewCustomWithoutButtons(c.T("close.title"), scroll, c.window)
	d.SetOnClosed(func() { c.closeDialogOpen = false })
	buttons := []fyne.CanvasObject{widget.NewButton(c.T("action.cancel"), d.Hide)}
	if canHide {
		buttons = append(buttons, widget.NewButton(c.T("close.hide"), func() {
			if remember.Checked {
				c.app.Preferences().SetString(prefCloseAction, "tray")
				c.refreshTray()
			}
			d.Hide()
			c.window.Hide()
		}))
	}
	quit := widget.NewButton(c.T("close.quit"), func() {
		if remember.Checked {
			c.app.Preferences().SetString(prefCloseAction, "quit")
		}
		d.Hide()
		c.stop(c.app.Quit)
	})
	quit.Importance = widget.DangerImportance
	c.setDialogButtons(d, append(buttons, quit)...)
	c.fitDialog(d, scroll)
	c.showDialog(d)
}

func (c *client) refreshTray() {
	if c.tray == nil {
		return
	}
	statusText := c.T("tray.idle")
	var toggleItem *fyne.MenuItem
	if c.cancel != nil {
		name := c.activeNetworkName()
		state := c.update.State
		statusText = c.T("tray.status", c.stateText(state), name)
		toggleItem = fyne.NewMenuItem(c.T("tray.disconnect", name), func() { fyne.Do(func() { c.stop(nil) }) })
		toggleItem.Disabled = c.busy || state == platform.Stopping
	} else if rec, ok := c.viewedRecord(); ok && len(rec.CSR) == 0 && time.Now().Before(minExpiry(rec)) {
		toggleItem = fyne.NewMenuItem(c.T("tray.connect", rec.Name), func() {
			fyne.Do(func() {
				if current, _, ok := c.recordByID(rec.ID); ok {
					c.connectRecord(current)
				}
			})
		})
		toggleItem.Disabled = c.busy
	} else {
		toggleItem = fyne.NewMenuItem(c.T("action.connect"), nil)
		toggleItem.Disabled = true
	}
	statusItem := fyne.NewMenuItem(statusText, nil)
	statusItem.Disabled = true
	quit := fyne.NewMenuItem(c.T("action.quit"), func() {
		fyne.Do(func() {
			if !c.busy {
				c.stop(c.app.Quit)
			}
		})
	})
	quit.IsQuit = true
	quit.Disabled = c.busy
	menu := fyne.NewMenu("Waysplice", statusItem, fyne.NewMenuItemSeparator(),
		fyne.NewMenuItem(c.T("tray.open"), func() { fyne.Do(func() { c.window.Show(); c.window.RequestFocus() }) }), toggleItem)
	if c.app.Preferences().String(prefCloseAction) != "" {
		menu.Items = append(menu.Items, fyne.NewMenuItem(c.T("tray.ask"), func() {
			fyne.Do(func() { c.app.Preferences().RemoveValue(prefCloseAction); c.refreshTray() })
		}))
	}
	menu.Items = append(menu.Items, fyne.NewMenuItemSeparator(), quit)
	c.tray.SetSystemTrayMenu(menu)
}
