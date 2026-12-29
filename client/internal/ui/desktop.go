package ui

import (
	"time"

	"gopkg.d7z.net/waysplice/client/internal/platform"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/driver/desktop"
	"fyne.io/fyne/v2/widget"
)

const prefCloseAction = "close_action"

func (c *client) registerShortcuts() {
	cv := c.window.Canvas()
	for key, fn := range map[fyne.KeyName]func(){
		fyne.KeyI: func() { c.importConfig(nil, false) },
		fyne.KeyN: c.newRequest,
	} {
		cv.AddShortcut(&desktop.CustomShortcut{KeyName: key, Modifier: fyne.KeyModifierShortcutDefault}, func(fyne.Shortcut) {
			if c.signingOnly {
				return
			}
			if c.nav != nil {
				c.nav.dismiss()
			}
			if cv.Overlays().Top() == nil {
				c.leave(nil, fn)
			}
		})
	}
}

func (c *client) closeActionText(value string) string {
	switch value {
	case "tray":
		return c.T("close.hide")
	case "quit":
		return c.T("close.quit")
	default:
		return c.T("preferences.ask")
	}
}

func (c *client) setCloseAction(value string) {
	if value == "" {
		c.app.Preferences().RemoveValue(prefCloseAction)
	} else {
		c.app.Preferences().SetString(prefCloseAction, value)
	}
	if c.page != nil && c.page.refreshPreferences != nil {
		c.page.refreshPreferences()
	}
	c.refreshTray()
}

func (c *client) quit() {
	c.leave(nil, func() {
		c.stop(func(error) {
			if c.cancel == nil {
				c.app.Quit()
			}
		})
	})
}

func (c *client) handleClose() {
	if c.nav != nil {
		c.nav.dismiss()
	}
	if c.busy {
		if c.window.Canvas().Overlays().Top() == nil {
			c.details(c.T("action.wait"), bodyText(c.T("close.busy")))
		}
		return
	}
	if c.cancel == nil {
		c.quit()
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
			c.quit()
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
	d := c.newDialog(c.T("close.title"), c.T("close.quit"), content)
	d.onClosed = func() { c.closeDialogOpen = false }
	d.destructive = true
	var buttons []*widget.Button
	if canHide {
		buttons = append(buttons, widget.NewButton(c.T("close.hide"), func() {
			if remember.Checked {
				c.setCloseAction("tray")
			}
			d.close()
			c.window.Hide()
		}))
	}
	d.submit.OnTapped = func() {
		if remember.Checked {
			c.setCloseAction("quit")
		}
		d.close()
		c.quit()
	}
	d.show(buttons...)
}

func (c *client) refreshTray() {
	if c.tray == nil {
		return
	}
	statusText := c.T("tray.idle")
	var toggleItem *fyne.MenuItem
	if c.signingOnly {
		statusText = c.T("mode.signing")
	} else if c.cancel != nil {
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
				c.quit()
			}
		})
	})
	quit.IsQuit = true
	quit.Disabled = c.busy
	menu := fyne.NewMenu("Waysplice", statusItem, fyne.NewMenuItemSeparator(),
		fyne.NewMenuItem(c.T("tray.open"), func() { fyne.Do(func() { c.window.Show(); c.window.RequestFocus() }) }))
	if toggleItem != nil {
		menu.Items = append(menu.Items, toggleItem)
	}
	if !c.signingOnly && c.app.Preferences().String(prefCloseAction) != "" {
		menu.Items = append(menu.Items, fyne.NewMenuItem(c.T("tray.ask"), func() {
			fyne.Do(func() { c.setCloseAction("") })
		}))
	}
	menu.Items = append(menu.Items, fyne.NewMenuItemSeparator(), quit)
	c.tray.SetSystemTrayMenu(menu)
}
