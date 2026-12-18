package ui

import (
	"context"
	"testing"
	"time"

	"gopkg.d7z.net/waysplice/client/internal/i18n"
	"gopkg.d7z.net/waysplice/client/internal/platform"
	"gopkg.d7z.net/waysplice/client/internal/profile"
	"gopkg.d7z.net/waysplice/service"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/driver/desktop"
	"fyne.io/fyne/v2/test"
	"fyne.io/fyne/v2/widget"
	"github.com/stretchr/testify/require"
)

func TestLanguageSelection(t *testing.T) {
	app := testApp(t)
	app.Preferences().SetString(prefLanguage, "invalid")
	c := client{app: app, window: app.NewWindow("Waysplice"), mobile: true}

	system, err := platform.ReadLanguages()
	require.NoError(t, err)
	automatic := i18n.Match(system.System...)
	c.Language = c.readLanguage()
	require.Equal(t, automatic, c.Language)
	require.Empty(t, c.languagePreference)
	c.showHome()
	for _, choice := range i18n.Choices {
		test.Tap(button(t, c.window.Content(), c.T("language.title")))
		group := controls[*widget.RadioGroup](c.window.Canvas().Overlays().Top())
		require.NotEmpty(t, group)
		group[0].SetSelected(choice.Name)
		require.Nil(t, c.window.Canvas().Overlays().Top())
		require.Equal(t, choice.Tag, c.Language)
		require.Equal(t, string(choice.Tag), app.Preferences().String(prefLanguage))
	}

	desktop := client{app: app, window: app.NewWindow("Waysplice")}
	desktop.Language = desktop.readLanguage()
	require.Equal(t, c.languagePreference, desktop.languagePreference)
	desktop.showHome()
	test.Tap(button(t, desktop.window.Content(), desktop.T("language.title")))
	menus := controls[*widget.PopUpMenu](desktop.window.Canvas().Overlays().Top())
	require.NotEmpty(t, menus)
	menus[0].ActivateNext()
	menus[0].TriggerLast()
	require.Nil(t, desktop.window.Canvas().Overlays().Top())
	require.Empty(t, app.Preferences().String(prefLanguage))
	require.Equal(t, automatic, desktop.Language)
}

type testTray struct {
	desktop.App
	menu *fyne.Menu
}

func (t *testTray) SetSystemTrayMenu(menu *fyne.Menu) { t.menu = menu }

func TestLanguageChangePreservesSessionAndDraft(t *testing.T) {
	for _, mode := range []string{service.ModeVPN, service.ModeForward} {
		t.Run(mode, func(t *testing.T) {
			app := testApp(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			rec := profile.Record{ID: "corp", Name: "Office", Profile: service.Profile{Mode: mode}}
			rec.Info.NodeExpires = time.Now().Add(time.Hour)
			commands := make(chan platform.Command, 1)
			tray := &testTray{}
			c := client{
				app:       app,
				window:    app.NewWindow("Waysplice"),
				tray:      tray,
				Language:  i18n.English,
				records:   []profile.Record{rec},
				viewingID: rec.ID,
				activeID:  rec.ID,
				eventsID:  rec.ID,
				cancel:    cancel,
				commands:  commands,
			}

			c.showHome()
			started := time.Now().Add(-time.Minute)
			update := platform.Update{State: platform.Online, Started: started}
			update.Result.Snapshot.Node.Started = true
			update.Result.Snapshot.Traffic.SentBytes = 512
			c.showState(update)
			defer c.syncTicker(false)
			logText := func() string {
				c.diagnostics(rec)
				overlay := c.window.Canvas().Overlays().Top()
				test.Tap(button(t, overlay, c.T("diagnostics.copy")))
				test.Tap(button(t, overlay, c.T("action.close")))
				return app.Clipboard().Content()
			}
			before := logText()
			require.Contains(t, before, "sent_bytes=512 ")
			require.Contains(t, before, "Z  online")
			c.renameNetwork(rec)
			overlay := c.window.Canvas().Overlays().Top()
			name := controls[*widget.Entry](overlay)[0]
			name.SetText("東京")
			c.chooseLanguage("de")
			c.showState(update)
			c.chooseLanguage("ja")
			require.Equal(t, i18n.English, c.Language)
			require.Equal(t, "東京", name.Text)
			test.Tap(button(t, overlay, c.T("action.cancel")))
			require.Equal(t, i18n.Language("ja"), c.Language)
			require.Equal(t, rec.Name, c.records[0].Name)
			require.Equal(t, before, logText())
			c.setBusy(true)
			c.chooseLanguage("zh-Hant")
			require.Equal(t, i18n.Language("ja"), c.Language)
			c.setBusy(false)
			require.Equal(t, i18n.Language("zh-Hant"), c.Language)
			require.Equal(t, rec.ID, c.viewingID)
			require.Equal(t, rec.ID, c.activeID)
			require.Empty(t, commands)
			require.Equal(t, started, c.update.Started)
			require.NoError(t, ctx.Err())
			if mode == service.ModeVPN {
				test.Tap(button(t, c.window.Content(), c.T("action.disconnect")))
			} else {
				for _, item := range tray.menu.Items {
					if item.IsQuit {
						item.Action()
						break
					}
				}
				require.NotNil(t, c.afterStop)
			}
			require.ErrorIs(t, ctx.Err(), context.Canceled)
			require.Contains(t, logText(), "Z  stopping\n")
		})
	}
}
