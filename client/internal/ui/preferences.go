package ui

import (
	"gopkg.d7z.net/waysplice/client/internal/i18n"
	"gopkg.d7z.net/waysplice/client/internal/platform"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/theme"
)

func (c *client) applicationSettings() {
	c.backgroundPending = false
	body := container.NewVBox()
	page := c.openPage(c.T("preferences.title"), body, false)
	if c.nav != nil {
		c.nav.selectSection(c.nav.settings)
	}
	var languageButton *rowButton
	languageButton = newRowButton(c.T("language.title"), languageIcon, func() { c.showLanguages(languageButton) })
	rows := container.New(layout.NewCustomPaddedVBoxLayout(0))
	language := languageButton.addSummaryTo(rows, "")
	body.Add(card(panel, rows))
	icon := theme.CheckButtonIcon()
	if c.signingOnly {
		icon = theme.CheckButtonCheckedIcon()
	}
	mode := newRowButton(c.T("mode.signing"), icon, func() {
		if !c.signingOnly && c.cancel != nil {
			c.confirm(c.T("mode.disconnect", c.activeNetworkName()), c.T("mode.enable"), func() { c.changeSigningMode(true) })
			return
		}
		c.changeSigningMode(!c.signingOnly)
	})
	mode.Text = mode.title
	c.subscribe(func() {
		if c.busy || c.update.State == platform.Stopping {
			mode.Disable()
		} else {
			mode.Enable()
		}
	})
	body.Add(card(panel, container.NewVBox(mode, bodyText(c.T("mode.hint")))))
	body.Add(c.workspaceSettings())

	var closeAction pairedLabel
	if c.tray != nil && !c.signingOnly {
		var closeWindow *rowButton
		closeWindow = newRowButton(c.T("preferences.close"), theme.ComputerIcon(), func() {
			current := c.app.Preferences().String(prefCloseAction)
			var options []*fyne.MenuItem
			for _, value := range []string{"", "tray", "quit"} {
				item := fyne.NewMenuItem(c.closeActionText(value), func() { c.setCloseAction(value) })
				item.Checked = value == current
				options = append(options, item)
			}
			c.showMenu(closeWindow, options, false)
		})
		closeAction = closeWindow.addSummaryTo(rows, "")
	}
	background := container.NewVBox()
	if c.background != nil && !c.signingOnly {
		body.Add(pad(0, 4, bodyText(c.T("background.title"))))
		body.Add(background)
	}
	page.refreshPreferences = func() {
		name := c.T("language.auto")
		for _, choice := range i18n.Choices {
			if choice.Tag == c.languagePreference {
				name = choice.Name
				break
			}
		}
		language.setText(name)
		if closeAction.label != nil {
			closeAction.setText(c.closeActionText(c.app.Preferences().String(prefCloseAction)))
		}
		if c.background != nil && !c.signingOnly {
			c.refreshBackground(background, page.refreshPreferences)
		}
	}
	page.refreshPreferences()
}

func (c *client) changeSigningMode(enabled bool) {
	if c.busy || enabled == c.signingOnly || c.update.State == platform.Stopping {
		return
	}
	if !enabled {
		c.signingOnly = false
		c.app.Preferences().RemoveValue(prefSigningOnly + c.store.Dir)
		c.reloadWorkspace(nil)
		return
	}
	c.setBusy(true)
	c.stop(func(err error) {
		if err != nil {
			c.setBusy(false)
			c.details(c.T("mode.signing"), bodyText(c.Explain(err)))
			return
		}
		c.removePages(nil)
		c.signingOnly = true
		c.app.Preferences().SetBool(prefSigningOnly+c.store.Dir, true)
		c.records = nil
		c.history = sessionHistory{}
		c.backgroundPending = false
		c.update = platform.Update{State: platform.Idle}
		c.setBusy(false)
		c.showHome()
	})
}
