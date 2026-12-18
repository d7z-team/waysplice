package ui

import (
	"gopkg.d7z.net/waysplice/client/internal/platform"
	"gopkg.d7z.net/waysplice/service"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
)

const prefBackgroundPrompt = "background_prompt_shown"

var batteryIcon = theme.NewThemedResource(fyne.NewStaticResource("battery.svg", []byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="24" height="24">
<path d="M10 1h4v2h2a2 2 0 0 1 2 2v15a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h2zM8 5v15h8V5zM13 6l-4 7h3l-1 6 4-8h-3z"/>
</svg>`)))

func (c *client) promptBackground() {
	if !c.backgroundPending {
		return
	}
	if c.update.State != platform.Waiting && c.update.State != platform.Online {
		c.backgroundPending = c.update.State == platform.Permission || c.update.State == platform.Connecting
		return
	}
	if c.inBackground || c.busy || c.page != nil || c.window.Canvas().Overlays().Top() != nil {
		return
	}
	node := c.update.Result.Snapshot.Node
	if c.cancel == nil || c.activeID != c.viewingID || !node.Started || !node.Ready {
		return
	}
	c.backgroundPending = false
	prefs := c.app.Preferences()
	if prefs.Bool(prefBackgroundPrompt) {
		return
	}
	status, err := c.background.Read()
	if err != nil {
		fyne.LogError("Cannot read background settings", err)
		return
	}
	title, text := "background.prompt", "background.batteryHint"
	if status.BatteryExempt && (status.Restricted == nil || !*status.Restricted) {
		channel := status.VPNNotifications
		if rec, _, _ := c.recordByID(c.activeID); rec.Profile.Mode == service.ModeForward {
			channel = status.ForwardNotifications
		}
		if status.Notifications && (channel == nil || *channel) {
			return
		}
		title, text = "background.notifications", "background.notificationHint"
	}
	d := c.newDialog(c.T(title), c.T("background.settings"), bodyText(c.T(text)))
	d.cancel.SetText(c.T("background.later"))
	d.submit.OnTapped = func() {
		d.close()
		c.applicationSettings()
	}
	d.show()
	prefs.SetBool(prefBackgroundPrompt, true)
}

func (c *client) refreshBackground(body *fyne.Container, retry func()) {
	status, err := c.background.Read()
	body.RemoveAll()
	if err != nil {
		body.Add(bodyText(c.T("background.unavailable")))
		body.Add(action(c.T("action.retry"), theme.ViewRefreshIcon(), retry))
		return
	}

	rows := container.New(layout.NewCustomPaddedVBoxLayout(0))
	add := func(target, value string, icon fyne.Resource) {
		if len(rows.Objects) > 0 {
			rows.Add(widget.NewSeparator())
		}
		row := newRowButton(c.T("background."+target), icon, func() {
			if err := c.background.Open(target); err != nil {
				c.details(c.T("background.title"), bodyText(c.T("background.unavailable")))
			}
		})
		rows.Add(row.withLabel(widget.NewLabel(c.T(value))))
	}
	access := "action.open"
	if status.Restricted != nil {
		access = "background.unrestricted"
		if *status.Restricted {
			access = "background.restricted"
			body.Add(bodyText(c.T("background.restrictedHint")))
		}
	}
	enabled := func(on bool) string {
		if on {
			return "background.on"
		}
		return "background.off"
	}
	add("app", access, theme.SettingsIcon())
	add("battery", enabled(status.BatteryExempt), batteryIcon)
	if !status.Notifications || status.VPNNotifications == nil && status.ForwardNotifications == nil {
		add("notifications", enabled(status.Notifications), theme.InfoIcon())
	} else {
		if status.VPNNotifications != nil {
			add("vpn", enabled(*status.VPNNotifications), theme.InfoIcon())
		}
		if status.ForwardNotifications != nil {
			add("forward", enabled(*status.ForwardNotifications), theme.InfoIcon())
		}
	}
	body.Add(card(panel, rows))
	if !status.BatteryExempt {
		body.Add(bodyText(c.T("background.batteryHint")))
	}
	if status.StandbyRestricted {
		body.Add(bodyText(c.T("background.standby")))
	}
}
