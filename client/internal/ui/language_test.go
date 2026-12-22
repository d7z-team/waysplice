package ui

import (
	"context"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"gopkg.d7z.net/waysplice/client/internal/i18n"
	"gopkg.d7z.net/waysplice/client/internal/platform"
	"gopkg.d7z.net/waysplice/client/internal/profile"
	"gopkg.d7z.net/waysplice/service"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/driver/desktop"
	"fyne.io/fyne/v2/test"
	"fyne.io/fyne/v2/theme"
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
	tapMenuItem(t, menus[0], desktop.T("language.auto"))
	require.Nil(t, desktop.window.Canvas().Overlays().Top())
	require.Empty(t, app.Preferences().String(prefLanguage))
	require.Equal(t, automatic, desktop.Language)
}

type testTray struct {
	desktop.App
	menu *fyne.Menu
}

func (t *testTray) SetSystemTrayMenu(menu *fyne.Menu) { t.menu = menu }

func TestSettingsChangePreservesSessionAndDraft(t *testing.T) {
	for _, mode := range []string{service.ModeVPN, service.ModeForward} {
		synctest.Test(t, func(t *testing.T) {
			t.Logf("mode=%s", mode)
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
				history:   sessionHistory{networkID: rec.ID},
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
				overlay := c.page.content
				test.Tap(button(t, overlay, c.T("diagnostics.copy")))
				c.popPages(nil)
				sampled, contents, _ := strings.Cut(app.Clipboard().Content(), "\n")
				require.Equal(t, "snapshot="+c.history.sampled.UTC().Format(time.RFC3339), sampled)
				return contents
			}
			before := logText()
			require.Contains(t, before, "sent_bytes=512 ")
			require.Contains(t, before, "Z  online")
			c.renameNetwork(rec)
			overlay := c.window.Canvas().Overlays().Top()
			name := controls[*formEntry](overlay)[0]
			name.SetText("東京")
			c.chooseLanguage("de")
			p := app.Settings().Theme().(*palette)
			p.appearance = platform.DesktopAppearance(0xff1266cc)
			app.Settings().SetTheme(p)
			c.showState(update)
			c.chooseLanguage("ja")
			c.display = platform.DisplayMetrics{Density: 1, Text: 17, Heading: 27, Subheading: 21, Caption: 13}
			require.False(t, c.applyPendingSettings())
			require.Equal(t, i18n.English, c.Language)
			require.Same(t, overlay, c.window.Canvas().Overlays().Top())
			require.Equal(t, "東京", name.Text)
			test.Tap(button(t, overlay, c.T("action.cancel")))
			require.Equal(t, i18n.Language("ja"), c.Language)
			require.Equal(t, c.display, app.Settings().Theme().(*palette).display)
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
				test.Tap(connectionAction(t, c.window.Content(), c.T("action.disconnect")))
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

func TestApplicationSettingsWhileConnected(t *testing.T) {
	c := editingClient(t)
	tray := &testTray{}
	c.tray = tray
	c.activeID, c.cancel = c.viewingID, func() { t.Fatal("settings disconnected the network") }
	c.window.Resize(fyne.NewSize(924, 684))
	c.showHome()
	cv := c.window.Canvas()
	c.connectionSettings(c.records[0])
	mode := controls[*widget.RadioGroup](c.page.content)[0]
	mode.SetSelected(c.T("network.forward"))
	tapRow(t, c.window.Content(), c.T("preferences.title"))
	test.Tap(button(t, cv.Overlays().Top(), c.T("action.cancel")))
	require.True(t, c.page.dirty())
	require.Equal(t, c.T("network.forward"), mode.Selected)
	tapRow(t, c.window.Content(), c.T("preferences.title"))
	test.Tap(button(t, cv.Overlays().Top(), c.T("action.discard")))
	require.Equal(t, service.ModeVPN, c.records[0].Profile.Mode)
	tapRow(t, c.page.content, c.T("language.title"))
	menu := controls[*widget.PopUpMenu](cv.Overlays().Top())[0]
	p := c.app.Settings().Theme().(*palette)
	p.regular, p.bold = theme.DefaultTextItalicFont(), theme.DefaultTextBoldItalicFont()
	tapMenuItem(t, menu, "Deutsch")
	require.Equal(t, i18n.Language("de"), c.Language)
	for _, style := range []fyne.TextStyle{{}, {Bold: true}} {
		require.Same(t, p.Theme.Font(style), c.app.Settings().Theme().Font(style))
	}
	require.Equal(t, "de", c.app.Preferences().String(prefLanguage))
	require.NotNil(t, c.page)
	require.Contains(t, labelText(c.page.content), "Deutsch")
	for _, action := range []string{"", "tray", "quit"} {
		tapRow(t, c.page.content, c.T("preferences.close"))
		menu := controls[*widget.PopUpMenu](cv.Overlays().Top())[0]
		tapMenuItem(t, menu, c.closeActionText(action))
		require.Equal(t, action, c.app.Preferences().String(prefCloseAction))
		require.Contains(t, labelText(c.page.content), c.closeActionText(action))
	}
	for _, item := range tray.menu.Items {
		if item.Label == c.T("tray.ask") {
			item.Action()
			break
		}
	}
	require.Empty(t, c.app.Preferences().String(prefCloseAction))
	require.Contains(t, labelText(c.page.content), c.T("preferences.ask"))
	tapRow(t, c.window.Content(), c.records[0].Name)
	require.Nil(t, c.page)
	require.Equal(t, c.records[0].ID, c.activeID)
}
