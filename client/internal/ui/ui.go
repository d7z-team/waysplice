// Package ui presents the local network client. Mutable view state belongs to Fyne's UI thread.
package ui

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"gopkg.d7z.net/waysplice/client/internal/i18n"
	"gopkg.d7z.net/waysplice/client/internal/platform"
	"gopkg.d7z.net/waysplice/client/internal/profile"
	"gopkg.d7z.net/waysplice/client/internal/workspace"
	"gopkg.d7z.net/waysplice/service"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/driver/desktop"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
)

const prefLastNetwork = "last_network:"

type client struct {
	homeDirty bool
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
	afterStop       func()
	history         sessionHistory
	refreshTime     func()
	busy            bool
	mobile          bool
	subscribers     []func()
	tickerStop      context.CancelFunc
	closeDialogOpen bool
	nav             *navigation
	feedback        *widget.Label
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
	spinner := widget.NewActivity()
	spinner.Start()
	w.SetContent(container.NewCenter(spinner))
	go func() {
		records, err := store.Load(context.Background())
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
	if c.readDisplay(p) {
		c.app.Settings().SetTheme(p)
	}
	next := c.readLanguage()
	if next != cmp.Or(c.pendingLanguage, c.Language) {
		platform.UpdateNotificationLanguage(next)
		c.pendingLanguage = next
		if next == c.Language {
			c.pendingLanguage = ""
		}
	}
	if !c.applyPendingSettings() {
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
	if c.busy || c.page != nil && !preferences || c.window.Canvas().Overlays().Top() != nil {
		return false
	}
	p := c.app.Settings().Theme().(*palette)
	scale := c.window.Canvas().Scale()
	displayChanged := c.display.Density > 0 && (p.display != c.display || p.scale != scale)
	if !displayChanged && c.pendingLanguage == "" {
		return false
	}
	if c.mobile && c.pendingLanguage != "" {
		p.setFonts(c.pendingLanguage)
	}
	if displayChanged || c.mobile {
		p.display, p.scale = c.display, scale
		c.app.Settings().SetTheme(p)
	}
	c.Language, c.pendingLanguage = cmp.Or(c.pendingLanguage, c.Language), ""
	if preferences {
		c.removePages(nil)
	}
	c.showHome()
	if preferences {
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
	r, ok := c.viewedRecord()
	if !ok {
		add := action(c.T("network.import"), theme.FolderOpenIcon(), func() { c.importFile(nil, false) })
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
	c.feedback = widget.NewLabel("")
	c.feedback.Importance = widget.SuccessImportance
	c.feedback.Hide()
	title.Truncation = fyne.TextTruncateEllipsis

	header := container.NewBorder(nil, nil, c.nav.menu, container.NewHBox(centerY(c.feedback), busy, more), centerY(title))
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
		activate := widget.NewButtonWithIcon(c.T("request.import"), theme.FolderOpenIcon(), func() { c.importFile(&r, false) })
		activate.Importance = widget.HighImportance
		content.Add(card(panel, container.NewVBox(
			heading(c.T("request.waiting")),
			bodyText(c.T("request.hint")),
			c.fingerprint("SPKI", r.RequestFingerprint()),
			c.copyAndExport(c.T("request.copy"), c.T("request.export"), workspace.PortableName(r.Name)+".csr", func() string { return string(r.CSR) }),
			pad(0, 4, activate),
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

func (c *client) showState(u platform.Update) {
	now := time.Now()
	stateChanged := c.update.State != u.State
	if stateChanged {
		c.history.events = append(c.history.events, stateEvent{at: now, state: u.State})
		if len(c.history.events) > 100 {
			c.history.events = slices.Clone(c.history.events[len(c.history.events)-100:])
		}
	}
	if u.Result.Snapshot.Node.Started {
		c.history.snapshot = u.Result.Snapshot
		c.history.sampled = now
	}
	c.update = u
	c.syncTicker(u.State == platform.Online)
	c.notify()
	if stateChanged {
		c.refreshTray()
	}
	c.promptBackground()
}

func (c *client) syncTicker(run bool) {
	if !run {
		if c.tickerStop != nil {
			c.tickerStop()
			c.tickerStop = nil
		}
		return
	}
	if c.tickerStop != nil {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	c.tickerStop = cancel
	go func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				fyne.Do(func() {
					if ctx.Err() == nil && c.update.State == platform.Online && c.refreshTime != nil {
						c.refreshTime()
					}
				})
			}
		}
	}()
}

func (c *client) start(rec profile.Record, key []byte, afterSave bool) {
	if c.cancel != nil || c.busy {
		clear(key)
		return
	}
	c.sessionKey = key
	if key != nil {
		rec.Profile.Key = key
	}
	ctx, cancel := context.WithCancel(context.Background())
	commands := make(chan platform.Command, 1)
	c.commands, c.cancel, c.activeID = commands, cancel, rec.ID
	c.history = sessionHistory{networkID: rec.ID}
	c.backgroundPending = c.background != nil && !afterSave
	state := platform.Permission
	if rec.Profile.Mode == service.ModeForward {
		state = platform.Connecting
	}
	c.showState(platform.Update{State: state})
	go func() {
		err := platform.Run(ctx, rec, commands, func(u platform.Update) {
			fyne.Do(func() {
				if ctx.Err() == nil {
					c.showState(u)
				}
			})
		})
		fyne.Do(func() {
			clear(c.sessionKey)
			c.sessionKey = nil
			c.cancel = nil
			c.commands = nil
			c.activeID = ""
			select {
			case pending := <-commands:
				pending.Reply(platform.Result{}, i18n.Problem{Code: "error.ended"})
			default:
			}
			state := platform.Idle
			if ctx.Err() == nil && err != nil && !errors.Is(err, context.Canceled) {
				state = platform.Failed
				c.history.failure = err
				if afterSave && !c.history.snapshot.Node.Started {
					c.history.failure = errors.Join(i18n.Problem{Code: "error.restart"}, err)
				}
			}
			cancel()
			c.showState(platform.Update{State: state})
			if next := c.afterStop; next != nil {
				c.afterStop = nil
				next()
			}
		})
	}()
}

func (c *client) stop(after func()) {
	if c.cancel == nil {
		if after != nil {
			after()
		}
		return
	}
	if after != nil {
		c.afterStop = after
	}
	c.showState(platform.Update{State: platform.Stopping})
	c.cancel()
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

func (c *client) connectRecord(rec profile.Record) {
	if c.busy || c.update.State == platform.Stopping {
		return
	}
	if len(rec.CSR) > 0 || !time.Now().Before(minExpiry(rec)) {
		return
	}
	if c.cancel == nil {
		c.unlockAndStart(rec)
		return
	}
	if c.activeID == rec.ID {
		return
	}
	activeID := c.activeID
	d := c.newDialog(c.T("action.switchNetwork"), c.T("action.switch"), bodyText(c.T("network.switch", c.activeNetworkName(), rec.Name)))
	d.submit.OnTapped = func() {
		d.close()
		if !c.busy && c.activeID == activeID && c.update.State != platform.Stopping {
			c.unlockAndStart(rec)
		}
	}
	d.show()
}

func (c *client) unlockAndStart(rec profile.Record) {
	if !rec.Locked() {
		c.stop(func() { c.start(rec, nil, false) })
		return
	}
	active := c.commands
	pass := secretField(c.T("key.password"))
	failure := bodyText("")
	failure.Importance = widget.DangerImportance
	failure.Hide()
	d := c.newDialog(rec.Name, c.T("action.connect"), container.NewVBox(pass, failure))
	pass.OnSubmitted = func(string) {
		if !d.closed && !d.submit.Disabled() {
			d.submit.OnTapped()
		}
	}
	d.submit.OnTapped = func() {
		if c.busy {
			return
		}
		secret := pass.Text
		pass.SetText("")
		c.setBusy(true)
		pass.Disable()
		d.submit.Disable()
		go func() {
			key, err := rec.Unlock(context.Background(), secret)
			fyne.Do(func() {
				c.setBusy(false)
				if d.closed || c.commands != active || c.update.State == platform.Stopping {
					clear(key)
					d.close()
					return
				}
				if err != nil {
					pass.Enable()
					d.submit.Enable()
					failure.SetText(c.T("key.failed"))
					failure.Show()
					d.reflow()
					c.window.Canvas().Focus(pass)
					return
				}
				d.close()
				c.stop(func() { c.start(rec, key, false) })
			})
		}()
	}
	d.show()
	c.window.Canvas().Focus(pass)
}

func (c *client) send(req platform.Request, reply func(platform.Result, error)) {
	if c.commands == nil || c.update.State == platform.Stopping {
		reply(platform.Result{}, i18n.Problem{Code: "error.ended"})
		return
	}
	session := c.commands
	command := platform.Command{Request: req, Reply: func(result platform.Result, err error) {
		fyne.Do(func() {
			if session != c.commands {
				reply(platform.Result{}, i18n.Problem{Code: "error.ended"})
				return
			}
			reply(result, err)
		})
	}}
	select {
	case c.commands <- command:
	default:
		reply(platform.Result{}, i18n.Problem{Code: "error.busy"})
	}
}
