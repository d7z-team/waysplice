package ui

import (
	"cmp"
	"slices"

	"gopkg.d7z.net/waysplice/client/internal/i18n"
	"gopkg.d7z.net/waysplice/client/internal/platform"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
)

const prefLanguage = "language"

var languageIcon = theme.NewThemedResource(fyne.NewStaticResource("language.svg", []byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="24" height="24">
<path d="M12 1a11 11 0 1 0 0 22 11 11 0 1 0 0-22Zm0 2a9 9 0 1 1 0 18 9 9 0 1 1 0-18Z"/>
<path d="M2 11h20v2H2z"/>
<path d="M11 2Q3 12 11 22h2Q5 12 13 2zM11 2Q19 12 11 22h2Q21 12 13 2z"/>
</svg>`)))

func (c *client) stateText(state platform.State) string {
	return c.T("state." + string(cmp.Or(state, platform.Connecting)))
}

func (c *client) readLanguage() i18n.Language {
	settings, err := platform.ReadLanguages()
	if err != nil {
		fyne.LogError("Cannot read language preferences", err)
		if c.languageManaged {
			return c.Language
		}
	}
	c.languageManaged = settings.App != nil
	var effective i18n.Language
	c.languagePreference, effective = settings.Resolve(c.app.Preferences().String(prefLanguage))
	return effective
}

func (c *client) refreshLanguage() {
	next := c.readLanguage()
	if next == cmp.Or(c.pendingLanguage, c.Language) {
		return
	}
	platform.UpdateNotificationLanguage(next)
	if next == c.Language {
		c.pendingLanguage = ""
		return
	}
	c.pendingLanguage = next
	c.applyPendingLanguage()
}

// Defer system changes while an overlay owns a draft or an operation is pending.
func (c *client) applyPendingLanguage() bool {
	if c.pendingLanguage == "" || c.busy || c.window.Canvas().Overlays().Top() != nil {
		return false
	}
	c.Language, c.pendingLanguage = c.pendingLanguage, ""
	c.showHome()
	return true
}

func (c *client) chooseLanguage(tag i18n.Language) {
	if c.languageManaged {
		if err := platform.SetLanguage(tag); err != nil {
			c.details(c.T("language.failed"), bodyText(c.Explain(err)))
			return
		}
	} else if tag == "" {
		c.app.Preferences().RemoveValue(prefLanguage)
	} else {
		c.app.Preferences().SetString(prefLanguage, string(tag))
	}
	c.refreshLanguage()
}

func (c *client) languageButton(closeMenu func()) *widget.Button {
	var button *widget.Button
	button = action(c.T("language.title"), languageIcon, func() {
		closeMenu()
		choices := append([]i18n.Choice{{Name: c.T("language.auto")}}, i18n.Choices...)
		if !c.mobile {
			items := make([]*fyne.MenuItem, len(choices))
			for i, choice := range choices {
				item := fyne.NewMenuItem(choice.Name, func() { c.chooseLanguage(choice.Tag) })
				item.Checked = choice.Tag == c.languagePreference
				items[i] = item
			}
			menu := widget.NewPopUpMenu(fyne.NewMenu("", items...), c.window.Canvas())
			menu.OnDismiss = func() { menu.Hide(); c.applyPendingLanguage() }
			menu.ShowAtRelativePosition(fyne.NewPos(0, -menu.MinSize().Height), button)
			return
		}
		names := make([]string, len(choices))
		var selected string
		for i, choice := range choices {
			names[i] = choice.Name
			if choice.Tag == c.languagePreference {
				selected = choice.Name
			}
		}
		list := widget.NewRadioGroup(names, nil)
		list.Required = true
		list.SetSelected(selected)
		d := c.details(c.T("language.title"), list)
		list.OnChanged = func(name string) {
			if i := slices.Index(names, name); i >= 0 {
				d.Hide()
				c.chooseLanguage(choices[i].Tag)
			}
		}
	})
	return button
}
