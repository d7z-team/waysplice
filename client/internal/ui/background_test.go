package ui

import (
	"context"
	"errors"
	"testing"

	"gopkg.d7z.net/waysplice/client/internal/platform"
	"gopkg.d7z.net/waysplice/service"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/driver/mobile"
	"fyne.io/fyne/v2/test"
	"github.com/stretchr/testify/require"
)

func TestBackgroundPromptAfterStartup(t *testing.T) {
	c := editingClient(t)
	c.app.Preferences().SetString(prefLanguage, string(c.Language))
	c.activeID, c.cancel = c.viewingID, func() { t.Fatal("connection cancelled") }
	reads := 0
	c.background = &platform.BackgroundSettings{Read: func() (platform.BackgroundStatus, error) {
		reads++
		return platform.BackgroundStatus{}, nil
	}}
	cv := c.window.Canvas()
	ready := platform.Update{State: platform.Waiting}
	ready.Result.Snapshot.Node.Started, ready.Result.Snapshot.Node.Ready = true, true

	c.backgroundPending = true
	c.showState(platform.Update{State: platform.Permission})
	c.showState(platform.Update{State: platform.Failed})
	c.showState(ready)
	c.backgroundPending = true
	c.showState(platform.Update{State: platform.Connecting})
	c.showState(platform.Update{State: platform.Recovering})
	c.showState(ready)
	require.Zero(t, reads)

	c.backgroundPending = true
	c.showState(platform.Update{State: platform.Waiting})
	c.windowChanged(false)
	c.showState(ready)
	d := c.details("Office", bodyText("Office"))
	c.windowChanged(true)
	require.Same(t, d, cv.Overlays().Top())
	require.False(t, c.app.Preferences().Bool(prefBackgroundPrompt))
	require.Zero(t, reads)
	d.close()
	c.showState(ready)
	require.Equal(t, c.T("background.prompt"), cv.Overlays().Top().(*modal).title.Text)
	cv.OnTypedKey()(&fyne.KeyEvent{Name: mobile.KeyBack})
	require.True(t, c.app.Preferences().Bool(prefBackgroundPrompt))

	c.records[0].Profile.Mode = service.ModeForward
	c.backgroundPending = true
	c.showState(ready)
	require.Nil(t, cv.Overlays().Top())
	require.Equal(t, 1, reads)
}

func TestBackgroundSettingsFollowSystem(t *testing.T) {
	c := editingClient(t)
	c.app.Preferences().SetString(prefLanguage, string(c.Language))
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	c.activeID, c.cancel = c.viewingID, cancel
	status := platform.BackgroundStatus{BatteryExempt: true, Notifications: true, ForwardNotifications: new(false)}
	var opened []string
	c.background = &platform.BackgroundSettings{
		Read: func() (platform.BackgroundStatus, error) { return status, nil },
		Open: func(target string) error { opened = append(opened, target); return nil },
	}
	cv := c.window.Canvas()
	ready := platform.Update{State: platform.Online}
	ready.Result.Snapshot.Node.Started, ready.Result.Snapshot.Node.Ready = true, true
	defer c.syncTicker(false)
	c.backgroundPending = true
	c.showState(ready)
	require.Nil(t, cv.Overlays().Top())
	require.False(t, c.app.Preferences().Bool(prefBackgroundPrompt))

	c.records[0].Profile.Mode = service.ModeForward
	c.backgroundPending = true
	c.showState(ready)
	d := cv.Overlays().Top().(*modal)
	require.Equal(t, c.T("background.notifications"), d.title.Text)
	test.Tap(d.submit)
	require.Empty(t, opened)
	page := c.page.content
	tapRow(t, page, c.T("background.forward"))
	c.windowChanged(false)
	status.VPNNotifications = new(true)
	status.Notifications = false
	status.Restricted = new(true)
	status.BatteryExempt = false
	c.windowChanged(true)
	require.Contains(t, labelText(page), c.T("background.restricted"))
	tapRow(t, page, c.T("background.app"))
	tapRow(t, page, c.T("background.battery"))
	tapRow(t, page, c.T("background.notifications"))
	status.BatteryExempt = true
	c.windowChanged(true)
	require.Contains(t, labelText(page), c.T("background.off"))
	tapRow(t, page, c.T("background.notifications"))

	status.Notifications = true
	status.Restricted = new(false)
	status.ForwardNotifications = new(true)
	c.windowChanged(true)
	require.Contains(t, labelText(page), c.T("background.unrestricted"))
	tapRow(t, page, c.T("background.vpn"))
	tapRow(t, page, c.T("background.forward"))
	require.Equal(t, []string{"forward", "app", "battery", "notifications", "notifications", "vpn", "forward"}, opened)
	cv.OnTypedKey()(&fyne.KeyEvent{Name: mobile.KeyBack})
	require.Nil(t, c.page)
	require.NoError(t, ctx.Err())
}

func TestBackgroundSettingsRetry(t *testing.T) {
	c := editingClient(t)
	err := errors.New("settings unavailable")
	c.background = &platform.BackgroundSettings{
		Read: func() (platform.BackgroundStatus, error) { return platform.BackgroundStatus{}, err },
		Open: func(string) error { return errors.New("permission denied") },
	}
	c.activeID, c.cancel = c.viewingID, func() { t.Fatal("connection cancelled") }
	c.showHome()
	cv := c.window.Canvas()
	test.Tap(c.nav.menu)
	tapRow(t, cv.Overlays().Top(), c.T("preferences.title"))
	page := c.page.content
	err = nil
	test.Tap(button(t, page, c.T("action.retry")))
	tapRow(t, page, c.T("background.battery"))
	test.Tap(button(t, cv.Overlays().Top(), c.T("action.close")))
	require.Same(t, page, c.page.content)
	require.Equal(t, c.viewingID, c.activeID)
}
