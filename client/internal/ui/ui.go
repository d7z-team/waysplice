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
	"gopkg.d7z.net/waysplice/service"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/driver/desktop"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
)

const prefLastNetwork = "last_network_id"

type event struct {
	Time  time.Time
	State platform.State
}

type client struct {
	i18n.Language
	languagePreference i18n.Language
	languageManaged    bool
	pendingLanguage    i18n.Language

	app             fyne.App
	window          fyne.Window
	tray            desktop.App
	store           profile.Store
	records         []profile.Record
	viewingID       string
	activeID        string
	update          platform.Update
	cancel          context.CancelFunc
	commands        chan platform.Command
	afterStop       func()
	failure         error
	events          []event
	eventsID        string
	refreshTime     func()
	busy            bool
	mobile          bool
	subscribers     map[uint64]func()
	nextListener    uint64
	tickerStop      context.CancelFunc
	closeDialogOpen bool
}

func New(a fyne.App) fyne.Window {
	a.Settings().SetTheme(palette{theme.DefaultTheme()})
	w := a.NewWindow("Waysplice")
	c := &client{
		app:    a,
		window: w,
		mobile: a.Driver().Device().IsMobile(),
	}
	c.Language = c.readLanguage()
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
	}
	store, err := platform.Storage()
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
			c.viewingID = a.Preferences().String(prefLastNetwork)
			a.Settings().AddListener(func(fyne.Settings) {
				fyne.Do(func() {
					if content := c.window.Content(); content != nil {
						content.Refresh()
					}
					c.notify()
				})
			})
			refreshLanguage := func() { fyne.Do(c.refreshLanguage) }
			a.Lifecycle().SetOnEnteredForeground(refreshLanguage)
			platform.OnLanguageChange(refreshLanguage)
			platform.UpdateNotificationLanguage(c.Language)
			c.showHome()
			if err != nil {
				c.details(c.T("network.loadFailed"), bodyText(c.Explain(err)))
			}
		})
	}()
	return w
}

func (c *client) subscribe(fn func()) func() {
	if c.subscribers == nil {
		c.subscribers = make(map[uint64]func())
	}
	c.nextListener++
	id := c.nextListener
	c.subscribers[id] = fn
	fn()
	return func() {
		delete(c.subscribers, id)
	}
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
	if c.applyPendingLanguage() {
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
	for i, rec := range c.records {
		if rec.ID == id {
			return rec, i, true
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
	clear(c.subscribers)
	c.refreshTime = nil
	defer c.refreshTray()

	var menu *dialog.CustomDialog
	closeMenu := func() {
		if menu != nil {
			menu.Hide()
			menu = nil
		}
	}
	add := action(c.T("network.import"), theme.FolderOpenIcon(), func() { closeMenu(); c.importFile(nil) })
	request := action(c.T("request.new"), theme.DocumentCreateIcon(), func() { closeMenu(); c.newRequest() })
	language := c.languageButton(closeMenu)
	busy := widget.NewActivity()
	c.subscribe(func() {
		if c.busy {
			add.Disable()
			request.Disable()
			busy.Show()
			busy.Start()
		} else {
			add.Enable()
			request.Enable()
			busy.Stop()
			busy.Hide()
		}
	})
	r, ok := c.viewedRecord()
	if !ok {
		add.Importance = widget.HighImportance
		add.Alignment, request.Alignment = widget.ButtonAlignCenter, widget.ButtonAlignCenter
		guide := bodyText(c.T("network.empty"))
		guide.Alignment = fyne.TextAlignCenter
		box := container.NewVBox(layout.NewSpacer(),
			pad(0, 4, c.brand(76)), container.NewCenter(heading("Waysplice")),
			pad(0, 8, guide), add, request, container.NewCenter(language), container.NewCenter(busy), layout.NewSpacer())
		c.window.SetContent(container.NewVScroll(pad(24, 16, container.New(maxWidthLayout{max: 328}, box))))
		return
	}

	networks := container.NewVBox()
	for _, rec := range c.records {
		var suffix string
		icon := theme.ComputerIcon()
		switch {
		case len(rec.CSR) > 0:
			icon, suffix = theme.DocumentCreateIcon(), c.T("request.pending")
		case !time.Now().Before(minExpiry(rec)):
			icon, suffix = theme.WarningIcon(), c.T("label.expired")
		case rec.Profile.Mode == service.ModeForward:
			suffix = c.T("network.forwardBadge")
		default:
			suffix = "VPN"
		}
		badge := widget.NewLabel("")
		badge.SizeName = theme.SizeNameCaptionText
		c.subscribe(func() {
			text := suffix
			if c.cancel != nil && c.activeID == rec.ID {
				text = c.stateText(c.update.State)
			}
			if text != badge.Text {
				badge.SetText(text)
			}
		})
		networks.Add(newRow(rec.Name, icon, badge, rec.ID == r.ID, func() {
			closeMenu()
			c.switchTo(rec.ID)
		}))
	}
	actions := container.NewVBox(widget.NewSeparator(), add, request, language)
	var more *widget.Button
	more = action("", theme.MoreVerticalIcon(), func() { c.manageNetwork(more) })
	title := heading(r.Name)
	title.Truncation = fyne.TextTruncateEllipsis

	var left, switcher fyne.CanvasObject
	if c.mobile {
		switcher = action("", theme.MenuIcon(), func() {
			side := container.NewVBox(networks, actions)
			menu = c.details(c.T("network.list"), side)
		})
	} else {
		brand := container.NewHBox(c.brand(32), heading("Waysplice"))
		list := container.NewVScroll(networks)
		list.SetMinSize(fyne.NewSize(212, 48))
		nav := container.NewBorder(container.NewVBox(brand, widget.NewLabel(c.T("network.list"))), actions, nil, nil, list)
		left = newThemedCard(panel, 0, 12, 16, nav)
	}
	header := container.NewBorder(nil, nil, switcher, container.NewHBox(busy, more), title)
	content := container.New(layout.NewCustomPaddedVBoxLayout(12))

	active := widget.NewLabel("")
	active.Truncation = fyne.TextTruncateEllipsis
	show := action(c.T("action.view"), theme.NavigateNextIcon(), func() { c.switchTo(c.activeID) })
	stop := action(c.T("action.disconnect"), theme.LogoutIcon(), func() { c.stop(nil) })
	var bannerContent *fyne.Container
	if c.mobile {
		bannerContent = container.NewVBox(active, container.NewHBox(show, stop))
	} else {
		bannerContent = container.NewBorder(nil, nil, nil, container.NewHBox(show, stop), active)
	}
	banner := card(selected, bannerContent)
	c.subscribe(func() {
		if c.cancel == nil || c.activeID == r.ID {
			banner.Hide()
			return
		}
		active.SetText(c.stateText(c.update.State) + " · " + c.activeNetworkName())
		if c.update.State == platform.Stopping || c.busy {
			stop.Disable()
		} else {
			stop.Enable()
		}
		banner.Show()
	})
	content.Add(banner)
	if len(r.CSR) > 0 {
		activate := widget.NewButtonWithIcon(c.T("request.import"), theme.FolderOpenIcon(), func() { c.importFile(&r) })
		activate.Importance = widget.HighImportance
		content.Add(card(panel, container.NewVBox(
			heading(c.T("request.waiting")),
			bodyText(c.T("request.hint")),
			c.copyAndExport(c.T("request.copy"), c.T("request.export"), sanitizeFilename(r.Name)+".csr", func() string { return string(r.CSR) }),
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
	column := container.New(maxWidthLayout{max: 760}, body)
	c.window.SetContent(container.NewBorder(nil, nil, left, nil, pad(x, y, column)))
}

func minExpiry(rec profile.Record) time.Time {
	exp := rec.Info.NodeExpires
	if exp.IsZero() || (!rec.Info.GrantExpires.IsZero() && exp.After(rec.Info.GrantExpires)) {
		exp = rec.Info.GrantExpires
	}
	return exp
}

func sanitizeFilename(name string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return "node"
	}
	replacer := strings.NewReplacer("/", "-", "\\", "-", ":", "-", "*", "-", "?", "-", "\"", "-", "<", "-", ">", "-", "|", "-")
	return replacer.Replace(name)
}

func (c *client) showState(u platform.Update) {
	stateChanged := c.update.State != u.State
	if stateChanged {
		c.events = append(c.events, event{Time: time.Now(), State: u.State})
		if len(c.events) > 100 {
			c.events = slices.Clone(c.events[len(c.events)-100:])
		}
	}
	c.update = u
	c.syncTicker(u.State == platform.Online)
	c.notify()
	if stateChanged {
		c.refreshTray()
	}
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

func (c *client) start(rec profile.Record) {
	if c.cancel != nil || c.busy {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	commands := make(chan platform.Command, 1)
	c.commands, c.cancel, c.activeID, c.failure = commands, cancel, rec.ID, nil
	c.events = nil
	c.eventsID = rec.ID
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
				c.failure = err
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
		c.app.Preferences().RemoveValue(prefLastNetwork)
	} else {
		c.app.Preferences().SetString(prefLastNetwork, id)
	}
	c.showHome()
}

func (c *client) switchTo(id string) {
	if c.busy || id == "" || id == c.viewingID {
		return
	}
	c.selectNetwork(id)
}

func (c *client) connectRecord(rec profile.Record) {
	if c.busy || c.update.State == platform.Stopping {
		return
	}
	if len(rec.CSR) > 0 || !time.Now().Before(minExpiry(rec)) {
		return
	}
	if c.cancel == nil {
		c.start(rec)
		return
	}
	if c.activeID == rec.ID {
		return
	}
	activeID := c.activeID
	scroll := container.NewVScroll(bodyText(c.T("network.switch", c.activeNetworkName(), rec.Name)))
	d := dialog.NewCustomConfirm(c.T("action.switchNetwork"), c.T("action.switch"), c.T("action.cancel"), scroll, func(ok bool) {
		if ok && !c.busy && c.activeID == activeID && c.update.State != platform.Stopping {
			c.stop(func() { c.start(rec) })
		}
	}, c.window)
	c.fitDialog(d, scroll)
	c.showDialog(d)
}

func (c *client) send(req platform.Request, reply func(platform.Result, error)) {
	if c.commands == nil || c.update.State == platform.Stopping {
		reply(platform.Result{}, i18n.Problem{Code: "error.ended"})
		return
	}
	command := platform.Command{Request: req, Reply: func(result platform.Result, err error) {
		fyne.Do(func() { reply(result, err) })
	}}
	select {
	case c.commands <- command:
	default:
		reply(platform.Result{}, i18n.Problem{Code: "error.busy"})
	}
}
