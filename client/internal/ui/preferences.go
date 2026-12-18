package ui

import (
	"gopkg.d7z.net/waysplice/client/internal/i18n"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
)

func (c *client) applicationSettings() {
	c.backgroundPending = false
	body := container.NewVBox()
	page := c.openPage(c.T("preferences.title"), body, false)
	c.nav.selectSettings(true)
	lang := widget.NewLabel("")
	var language *rowButton
	language = newRowButton(c.T("language.title"), languageIcon, func() { c.showLanguages(language) })
	rows := container.New(layout.NewCustomPaddedVBoxLayout(0), language.withLabel(lang))
	body.Add(card(panel, rows))

	var closeAction *widget.Label
	if c.tray != nil {
		closeAction = widget.NewLabel("")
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
		rows.Add(widget.NewSeparator())
		rows.Add(closeWindow.withLabel(closeAction))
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
		lang.SetText(name)
		if closeAction != nil {
			closeAction.SetText(c.closeActionText(c.app.Preferences().String(prefCloseAction)))
		}
		if c.background != nil {
			c.refreshBackground(background, page.refreshPreferences)
		}
	}
	page.refreshPreferences()
}
