package ui

import (
	"gopkg.d7z.net/waysplice/client/internal/i18n"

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
	body.Add(c.workspaceSettings())

	var closeAction pairedLabel
	if c.tray != nil {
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
	if c.background != nil {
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
		if c.background != nil {
			c.refreshBackground(background, page.refreshPreferences)
		}
	}
	page.refreshPreferences()
}
