// Package ui presents the local network client. Mutable view state belongs to Fyne's UI thread.
package ui

import (
	"cmp"
	"context"
	"slices"
	"strings"
	"time"

	"gopkg.d7z.net/waysplice/client/internal/i18n"
	"gopkg.d7z.net/waysplice/client/internal/platform"
	"gopkg.d7z.net/waysplice/client/internal/profile"
	"gopkg.d7z.net/waysplice/client/internal/workspace"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/driver/desktop"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
)

const (
	prefLastNetwork = "last_network:"
	prefSigningOnly = "signing_only:"
)

type client struct {
	homeDirty   bool
	collapsed   map[string]bool
	signingOnly bool
	signingView signingSelection
	i18n.Language
	languagePreference i18n.Language
	languageManaged    bool
	pendingLanguage    i18n.Language
	display            platform.DisplayMetrics
	background         *platform.BackgroundSettings
	backgroundPending  bool
	inBackground       bool

	app             fyne.App
	window          fyne.Window
	tray            desktop.App
	store           profile.Store
	records         []profile.Record
	viewingID       string
	activeID        string
	sessionKey      []byte
	update          platform.Update
	cancel          context.CancelFunc
	commands        chan platform.Command
	afterStop       func(error)
	history         sessionHistory
	refreshTime     func()
	busy            bool
	mobile          bool
	subscribers     []func()
	tickerStop      context.CancelFunc
	closeDialogOpen bool
	nav             *navigation
	feedback        func(string)
	main            *fyne.Container
	page            *page
}

func New(a fyne.App, dir string) fyne.Window {
	w := a.NewWindow("Waysplice")
	c := &client{
		app:        a,
		window:     w,
		mobile:     a.Driver().Device().IsMobile(),
		background: platform.SystemBackgroundSettings(),
	}
	p := &palette{Theme: theme.DefaultTheme(), scale: w.Canvas().Scale()}
	c.readDisplay(p)
	p.display = c.display
	c.Language = c.readLanguage()
	p.setFonts(c.Language)
	a.Settings().SetTheme(p)
	w.SetPadded(false)
	if !c.mobile {
		w.Resize(fyne.NewSize(924, 684))
		if tray, ok := a.(desktop.App); ok && trayAvailable() {
			c.tray = tray
			tray.SetSystemTrayIcon(a.Icon())
			c.refreshTray()
			tray.SetSystemTrayWindow(w)
		}
		w.SetCloseIntercept(c.handleClose)
		c.registerShortcuts()
		ctx, cancel := context.WithCancel(context.Background())
		a.Lifecycle().SetOnStopped(cancel)
		go platform.WatchAccent(ctx, func(accent uint32) {
			colors := platform.DesktopAppearance(accent)
			fyne.Do(func() {
				if ctx.Err() == nil && p.appearance != colors {
					p.appearance = colors
					a.Settings().SetTheme(p)
				}
			})
		})
	}
	store, err := platform.Storage(dir)
	if err == nil {
		err = workspace.Init(store.Dir)
	}
	if err != nil {
		w.SetContent(pad(24, 24, container.NewVScroll(bodyText(c.T("error.load")+"\n"+c.Explain(err)))))
		return w
	}
	c.store = store
	c.signingOnly = a.Preferences().Bool(prefSigningOnly + store.Dir)
	spinner := widget.NewActivity()
	spinner.Start()
	w.SetContent(container.NewCenter(spinner))
	go func() {
		var records []profile.Record
		var err error
		if !c.signingOnly {
			records, err = store.Load(context.Background())
		}
		fyne.Do(func() {
			spinner.Stop()
			c.records = records
			c.sortRecords()
			c.viewingID = a.Preferences().String(prefLastNetwork + c.store.Dir)
			a.Settings().AddListener(func(fyne.Settings) {
				fyne.Do(func() {
					if content := c.window.Content(); content != nil {
						content.Refresh()
					}
					c.notify()
				})
			})
			if c.mobile {
				platform.OnWindowChange(c.windowChanged)
			} else {
				a.Lifecycle().SetOnEnteredForeground(func() { fyne.Do(c.refreshSettings) })
			}
			platform.UpdateNotificationLanguage(c.Language)
			c.showHome()
			if err != nil {
				c.details(c.T("network.loadFailed"), bodyText(c.Explain(err)))
			}
		})
	}()
	return w
}

func (c *client) windowChanged(focused bool) {
	fyne.Do(func() {
		c.inBackground = !focused
		if focused {
			c.refreshSettings()
		}
	})
}

func (c *client) readDisplay(p *palette) bool {
	if !c.mobile {
		return false
	}
	display, err := platform.ReadDisplay()
	if err != nil {
		fyne.LogError("Cannot read display metrics", err)
		return false
	}
	c.display = display.DisplayMetrics
	changed := p.appearance != display.Appearance
	p.appearance = display.Appearance
	return changed
}

func (c *client) refreshSettings() {
	p := c.app.Settings().Theme().(*palette)
	appearanceChanged := c.readDisplay(p)
	next := c.readLanguage()
	if next != cmp.Or(c.pendingLanguage, c.Language) {
		platform.UpdateNotificationLanguage(next)
		c.pendingLanguage = next
		if next == c.Language {
			c.pendingLanguage = ""
		}
	}
	if !c.applyPendingSettings() {
		if appearanceChanged {
			c.app.Settings().SetTheme(p)
		}
		c.notify()
		if c.page != nil && c.page.refreshPreferences != nil {
			c.page.refreshPreferences()
		}
	}
	c.promptBackground()
}

// Keep the current view while an overlay owns a draft or an operation is pending.
func (c *client) applyPendingSettings() bool {
	preferences := c.page != nil && c.page.refreshPreferences != nil
	signingHome := c.signingOnly && c.page != nil && c.page.parent == nil && c.page.refreshSigning != nil
	if c.busy || c.page != nil && !preferences && !signingHome || c.window.Canvas().Overlays().Top() != nil {
		return false
	}
	p := c.app.Settings().Theme().(*palette)
	scale := c.window.Canvas().Scale()
	displayChanged := c.display.Density > 0 && (p.display != c.display || p.scale != scale)
	if !displayChanged && c.pendingLanguage == "" {
		return false
	}
	if c.pendingLanguage != "" {
		c.Language, c.pendingLanguage = c.pendingLanguage, ""
		p.setFonts(c.Language)
	}
	p.display, p.scale = c.display, scale
	c.app.Settings().SetTheme(p)
	if preferences || signingHome {
		c.removePages(nil)
	}
	if c.signingOnly && c.nav != nil && c.nav.rebuildDesk != nil {
		c.nav.rebuildDesk()
		c.refreshTray()
	} else {
		c.showHome()
	}
	if preferences && !c.busy {
		c.applicationSettings()
	}
	return true
}

func (c *client) subscribe(fn func()) {
	c.subscribers = append(c.subscribers, fn)
	fn()
}

func (c *client) notify() {
	for _, fn := range c.subscribers {
		fn()
	}
}

func (c *client) setBusy(busy bool) {
	if c.busy == busy {
		return
	}
	c.busy = busy
	if c.applyPendingSettings() {
		return
	}
	c.notify()
	c.refreshTray()
}

func (c *client) sortRecords() {
	slices.SortFunc(c.records, func(a, b profile.Record) int {
		if d := strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)); d != 0 {
			return d
		}
		return cmp.Compare(a.ID, b.ID)
	})
}

func (c *client) recordByID(id string) (profile.Record, int, bool) {
	if id == "" {
		return profile.Record{}, -1, false
	}
	for i := range c.records {
		if c.records[i].ID == id {
			return c.records[i], i, true
		}
	}
	return profile.Record{}, -1, false
}

func (c *client) viewedRecord() (profile.Record, bool) {
	if rec, _, ok := c.recordByID(c.viewingID); ok {
		return rec, true
	}
	if len(c.records) == 0 {
		c.viewingID = ""
		return profile.Record{}, false
	}
	c.viewingID = c.records[0].ID
	return c.records[0], true
}

func (c *client) activeNetworkName() string {
	if rec, _, ok := c.recordByID(c.activeID); ok {
		return rec.Name
	}
	return c.T("network.current")
}

func (c *client) showHome() {
	c.homeDirty = false
	c.main = nil
	c.subscribers = nil
	c.refreshTime = nil

	if c.nav != nil {
		c.nav.detach()
		if c.nav.cancelExpiry != nil {
			c.nav.cancelExpiry()
		}
		c.nav = nil
	}
	busy := widget.NewActivity()
	if c.signingOnly {
		open := action(c.T("ca.title"), theme.DocumentIcon(), c.openSigning)
		settings := action(c.T("preferences.title"), theme.SettingsIcon(), c.applicationSettings)
		c.bindNetworkActions(busy, open, settings)
		c.setHomeContent(container.NewCenter(container.NewVBox(heading(c.T("mode.signing")), busy, open, settings)))
		c.refreshTray()
		c.openSigning()
		return
	}
	r, ok := c.viewedRecord()
	if !ok {
		add := action(c.T("network.import"), theme.FolderOpenIcon(), func() { c.importConfig(nil, false) })
		request := action(c.T("request.new"), theme.DocumentCreateIcon(), c.newRequest)
		sign := action(c.T("ca.title"), theme.DocumentCreateIcon(), c.openSigning)
		var language *widget.Button
		language = action(c.T("language.title"), languageIcon, func() { c.showLanguages(language) })
		settings := action(c.T("preferences.title"), theme.SettingsIcon(), c.applicationSettings)
		settings.Alignment = widget.ButtonAlignCenter
		sign.Alignment = widget.ButtonAlignCenter
		c.bindNetworkActions(busy, add, request, sign, settings)
		add.Importance = widget.HighImportance
		add.Alignment, request.Alignment = widget.ButtonAlignCenter, widget.ButtonAlignCenter
		guide := bodyText(c.T("network.empty"))
		guide.Alignment = fyne.TextAlignCenter
		box := container.NewVBox(layout.NewSpacer(),
			pad(0, 4, c.brand(76)), container.NewCenter(heading("Waysplice")),
			pad(0, 8, guide), add, request, sign, settings, container.NewCenter(language), container.NewCenter(busy), layout.NewSpacer())
		c.setHomeContent(container.NewVScroll(pad(24, 16, container.New(maxWidthLayout{max: 328}, box))))
		c.refreshTray()
		return
	}

	started := time.Now()
	c.nav = c.newNavigation(busy)
	var more *rowButton
	more = newRowButton(c.T("network.manage"), theme.MoreVerticalIcon(), func() { c.manageNetwork(more) })
	title := heading(r.Name)
	label, notify := newFeedback()
	c.feedback = notify
	title.Truncation = fyne.TextTruncateEllipsis

	header := container.NewBorder(nil, nil, c.nav.menu, container.NewHBox(centerY(label), busy, more), centerY(title))
	content := container.New(layout.NewCustomPaddedVBoxLayout(dp(12)))

	active := widget.NewLabel("")
	active.Truncation = fyne.TextTruncateEllipsis
	show := action(c.T("action.view"), theme.NavigateNextIcon(), func() { c.switchTo(c.activeID) })
	stop := action(c.T("action.disconnect"), theme.LogoutIcon(), func() { c.stop(nil) })
	banner := card(selected, container.New(&actionLayout{}, active, container.NewHBox(show, stop)))
	c.subscribe(func() {
		if c.cancel == nil || c.activeID == r.ID {
			banner.Hide()
			return
		}
		setLabelText(active, c.stateText(c.update.State)+" · "+c.activeNetworkName())
		if c.update.State == platform.Stopping || c.busy {
			stop.Disable()
		} else {
			stop.Enable()
		}
		banner.Show()
	})
	content.Add(banner)
	if len(r.CSR) > 0 {
		activate := widget.NewButtonWithIcon(c.T("request.import"), theme.FolderOpenIcon(), func() { c.importConfig(&r, false) })
		activate.Importance = widget.HighImportance
		content.Add(card(panel, container.NewVBox(
			heading(c.T("request.waiting")),
			bodyText(c.T("request.hint")),
			c.fingerprint("SPKI", r.RequestFingerprint()),
			c.copyAndExport(c.T("request.copy"), c.T("request.export"), workspace.PortableName(r.Name)+".csr", func() string { return string(r.CSR) }),
			pad(0, 4, activate),
			action(c.T("ca.localResults"), theme.DocumentIcon(), func() { c.localResults(r) }),
		)))
	} else {
		c.dashboard(content, r)
	}

	x, y := float32(24), float32(16)
	if c.mobile {
		x, y = 12, 12
	}
	scroll := container.NewVScroll(content)
	if !c.mobile {
		scroll.SetMinSize(fyne.NewSize(296, 160))
	}
	body := container.NewBorder(pad(0, 4, header), nil, nil, nil, scroll)
	c.main = container.NewStack(body)
	column := container.New(maxWidthLayout{max: 760}, c.main)
	c.setHomeContent(container.New(c.nav, c.nav.dock, pad(x, y, column)))
	c.refreshTray()
	c.nav.scheduleExpiry(started)
}

func minExpiry(rec profile.Record) time.Time {
	exp := rec.Info.NodeExpires
	if exp.IsZero() || (!rec.Info.GrantExpires.IsZero() && exp.After(rec.Info.GrantExpires)) {
		exp = rec.Info.GrantExpires
	}
	return exp
}

func (c *client) selectNetwork(id string) {
	c.viewingID = id
	if id == "" {
		c.app.Preferences().RemoveValue(prefLastNetwork + c.store.Dir)
	} else {
		c.app.Preferences().SetString(prefLastNetwork+c.store.Dir, id)
	}
	c.showHome()
}

func (c *client) switchTo(id string) {
	if id == "" || c.busy {
		return
	}
	c.leave(nil, func() {
		if id != c.viewingID {
			c.selectNetwork(id)
		}
	})
}
