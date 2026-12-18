// Package ui presents the local network client. Mutable view state belongs to Fyne's UI thread.
package ui

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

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

const (
	prefCloseAction = "close_action"
	prefLastNetwork = "last_network_id"
)

type client struct {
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
	failure         string
	events          []string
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
		app:         a,
		window:      w,
		mobile:      a.Driver().Device().IsMobile(),
		subscribers: make(map[uint64]func()),
	}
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
		w.SetContent(pad(24, 24, container.NewVScroll(bodyText(err.Error()))))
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
			if last := a.Preferences().String(prefLastNetwork); last != "" {
				if _, _, ok := c.recordByID(last); ok {
					c.viewingID = last
				}
			}
			if c.viewingID == "" && len(c.records) > 0 {
				c.viewingID = c.records[0].ID
			}
			a.Settings().AddListener(func(fyne.Settings) {
				fyne.Do(func() {
					if content := c.window.Content(); content != nil {
						content.Refresh()
					}
					c.notify()
				})
			})
			c.showHome()
			if err != nil {
				c.details("部分网络加载失败", bodyText(err.Error()))
			}
		})
	}()
	return w
}

func (c *client) registerShortcuts() {
	c.window.Canvas().AddShortcut(&desktop.CustomShortcut{KeyName: fyne.KeyI, Modifier: fyne.KeyModifierShortcutDefault}, func(fyne.Shortcut) {
		if c.window.Canvas().Overlays().Top() == nil {
			c.importFile(nil)
		}
	})
	c.window.Canvas().AddShortcut(&desktop.CustomShortcut{KeyName: fyne.KeyN, Modifier: fyne.KeyModifierShortcutDefault}, func(fyne.Shortcut) {
		if c.window.Canvas().Overlays().Top() == nil {
			c.newRequest()
		}
	})
}

func (c *client) handleClose() {
	if c.busy {
		dialog.ShowInformation("请稍候", "正在保存或校验配置，完成后再关闭窗口。", c.window)
		return
	}
	if c.cancel == nil {
		c.app.Quit()
		return
	}
	if c.closeDialogOpen {
		return
	}
	canHide := c.tray != nil && trayAvailable()
	if canHide {
		switch c.app.Preferences().String(prefCloseAction) {
		case "tray":
			c.window.Hide()
			return
		case "quit":
			c.stop(c.app.Quit)
			return
		}
	}
	c.closeDialogOpen = true
	activeName := "当前网络"
	if rec, _, ok := c.recordByID(c.activeID); ok {
		activeName = rec.Name
	}
	remember := widget.NewCheck("记住我的选择", nil)
	message := fmt.Sprintf("网络「%s」正在运行，关闭窗口后要如何处理？", activeName)
	if !canHide {
		message = fmt.Sprintf("退出将断开「%s」。如需保持连接，请最小化窗口。", activeName)
		remember.Hide()
	}
	content := container.NewVBox(bodyText(message), remember)
	scroll := container.NewVScroll(content)
	d := dialog.NewCustom("网络正在运行", "取消", scroll, c.window)
	d.SetOnClosed(func() { c.closeDialogOpen = false })
	buttons := []fyne.CanvasObject{widget.NewButton("取消", d.Hide)}
	if canHide {
		buttons = append(buttons, widget.NewButton("隐藏到托盘", func() {
			if remember.Checked {
				c.app.Preferences().SetString(prefCloseAction, "tray")
				c.refreshTray()
			}
			d.Hide()
			c.window.Hide()
		}))
	}
	quit := widget.NewButton("断开并退出", func() {
		if remember.Checked {
			c.app.Preferences().SetString(prefCloseAction, "quit")
		}
		d.Hide()
		c.stop(c.app.Quit)
	})
	quit.Importance = widget.DangerImportance
	d.SetButtons(append(buttons, quit))
	c.fitDialog(d, scroll)
	d.Show()
}

func (c *client) refreshTray() {
	if c.tray == nil {
		return
	}
	statusText := "状态：未连接"
	var toggleItem *fyne.MenuItem
	if c.cancel != nil {
		name := "当前网络"
		if rec, _, ok := c.recordByID(c.activeID); ok {
			name = rec.Name
		}
		state := c.update.State
		if state == "" {
			state = platform.Connecting
		}
		statusText = fmt.Sprintf("状态：%s · %s", state, name)
		toggleItem = fyne.NewMenuItem("断开 "+name, func() { fyne.Do(func() { c.stop(nil) }) })
		toggleItem.Disabled = c.busy || state == platform.Stopping
	} else if rec, ok := c.viewedRecord(); ok && len(rec.CSR) == 0 && time.Now().Before(minExpiry(rec)) {
		toggleItem = fyne.NewMenuItem("连接 "+rec.Name, func() {
			fyne.Do(func() {
				if current, _, ok := c.recordByID(rec.ID); ok {
					c.connectRecord(current)
				}
			})
		})
		toggleItem.Disabled = c.busy
	} else {
		toggleItem = fyne.NewMenuItem("连接", nil)
		toggleItem.Disabled = true
	}
	statusItem := fyne.NewMenuItem(statusText, nil)
	statusItem.Disabled = true
	quit := fyne.NewMenuItem("退出", func() {
		fyne.Do(func() {
			if !c.busy {
				c.stop(c.app.Quit)
			}
		})
	})
	quit.Disabled = c.busy
	menu := fyne.NewMenu("Waysplice", statusItem, fyne.NewMenuItemSeparator(),
		fyne.NewMenuItem("打开 Waysplice", func() { fyne.Do(func() { c.window.Show(); c.window.RequestFocus() }) }), toggleItem)
	if c.app.Preferences().String(prefCloseAction) != "" {
		menu.Items = append(menu.Items, fyne.NewMenuItem("关闭窗口时重新询问", func() {
			fyne.Do(func() { c.app.Preferences().RemoveValue(prefCloseAction); c.refreshTray() })
		}))
	}
	menu.Items = append(menu.Items, fyne.NewMenuItemSeparator(), quit)
	c.tray.SetSystemTrayMenu(menu)
}

func (c *client) subscribe(fn func()) func() {
	if c.subscribers == nil {
		c.subscribers = make(map[uint64]func())
	}
	c.nextListener++
	id := c.nextListener
	c.subscribers[id] = fn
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
	c.busy = busy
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
	if len(c.records) > 0 {
		c.viewingID = c.records[0].ID
		return c.records[0], true
	}
	return profile.Record{}, false
}

func (c *client) showHome() {
	c.subscribers = make(map[uint64]func())
	c.refreshTime = nil
	defer c.refreshTray()

	var menu *dialog.CustomDialog
	closeMenu := func() {
		if menu != nil {
			menu.Hide()
			menu = nil
		}
	}
	add := action("导入配置", theme.FolderOpenIcon(), func() { closeMenu(); c.importFile(nil) })
	request := action("创建申请", theme.DocumentCreateIcon(), func() { closeMenu(); c.newRequest() })
	busy := widget.NewActivity()
	refresh := func() {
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
	}
	c.subscribe(refresh)
	refresh()
	r, ok := c.viewedRecord()
	if !ok {
		add.Importance = widget.HighImportance
		add.Alignment, request.Alignment = widget.ButtonAlignCenter, widget.ButtonAlignCenter
		guide := bodyText("导入 .waysplice 或 .zip 配置包，\n也可以创建证书申请，交给管理员签发。")
		guide.Alignment = fyne.TextAlignCenter
		box := container.NewVBox(layout.NewSpacer(),
			pad(0, 4, c.brand(76)), container.NewCenter(heading("Waysplice")),
			pad(0, 8, guide), add, request, container.NewCenter(busy), layout.NewSpacer())
		c.window.SetContent(container.NewVScroll(pad(24, 16, container.New(maxWidthLayout{max: 328}, box))))
		return
	}

	networks := container.NewVBox()
	for _, rec := range c.records {
		var suffix string
		icon := theme.ComputerIcon()
		switch {
		case len(rec.CSR) > 0:
			icon, suffix = theme.DocumentCreateIcon(), "待签发"
		case !time.Now().Before(minExpiry(rec)):
			icon, suffix = theme.WarningIcon(), "已过期"
		case rec.Profile.Mode == service.ModeForward:
			suffix = "转发"
		default:
			suffix = "VPN"
		}
		badge := widget.NewLabel("")
		badge.SizeName = theme.SizeNameCaptionText
		update := func() {
			text := suffix
			if c.cancel != nil && c.activeID == rec.ID {
				text = string(c.update.State)
				if text == "" {
					text = "运行中"
				}
			}
			if text != badge.Text {
				badge.SetText(text)
			}
		}
		c.subscribe(update)
		update()
		networks.Add(newRow(rec.Name, icon, badge, rec.ID == r.ID, func() {
			closeMenu()
			c.switchTo(rec.ID)
		}))
	}
	actions := container.NewVBox(widget.NewSeparator(), add, request)
	var more *widget.Button
	more = action("", theme.MoreVerticalIcon(), func() { c.manageNetwork(more) })
	title := heading(r.Name)
	title.Truncation = fyne.TextTruncateEllipsis

	var left, switcher fyne.CanvasObject
	if c.mobile {
		switcher = action("", theme.MenuIcon(), func() {
			side := container.NewVBox(networks, actions)
			scroll := container.NewVScroll(side)
			menu = dialog.NewCustom("网络", "关闭", scroll, c.window)
			c.fitDialog(menu, scroll)
			menu.Show()
		})
	} else {
		brand := container.NewHBox(c.brand(32), heading("Waysplice"))
		list := container.NewVScroll(networks)
		list.SetMinSize(fyne.NewSize(212, 48))
		nav := container.NewBorder(container.NewVBox(brand, widget.NewLabel("网络")), actions, nil, nil, list)
		left = newThemedCard(panel, 0, 12, 16, nav)
	}
	header := container.NewBorder(nil, nil, switcher, container.NewHBox(busy, more), title)
	content := container.New(layout.NewCustomPaddedVBoxLayout(12))

	active := widget.NewLabel("")
	active.Truncation = fyne.TextTruncateEllipsis
	show := action("查看", theme.NavigateNextIcon(), func() { c.switchTo(c.activeID) })
	stop := action("断开", theme.LogoutIcon(), func() { c.stop(nil) })
	banner := card(selected, container.NewBorder(nil, nil, nil, container.NewHBox(show, stop), active))
	updateBanner := func() {
		if c.cancel == nil || c.activeID == r.ID {
			banner.Hide()
			return
		}
		if rec, _, found := c.recordByID(c.activeID); found {
			active.SetText(fmt.Sprintf("%s · %s", c.update.State, rec.Name))
			if c.update.State == platform.Stopping || c.busy {
				stop.Disable()
			} else {
				stop.Enable()
			}
			banner.Show()
		}
	}
	c.subscribe(updateBanner)
	updateBanner()
	content.Add(banner)
	if len(r.CSR) > 0 {
		activate := widget.NewButtonWithIcon("导入签发结果", theme.FolderOpenIcon(), func() { c.importFile(&r) })
		activate.Importance = widget.HighImportance
		content.Add(card(panel, container.NewVBox(
			heading("等待签发"),
			bodyText("将 CSR 文件交给管理员签发。收到配置包后，在本机导入即可加入网络。"),
			container.NewGridWithColumns(2,
				newCopyButton(c.app, "复制 CSR", func() string { return string(r.CSR) }),
				widget.NewButtonWithIcon("导出 CSR", theme.DocumentSaveIcon(), func() {
					c.export(sanitizeFilename(r.Name)+".csr", r.CSR)
				}),
			),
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
		c.events = append(c.events, time.Now().Format(time.DateTime)+"  "+string(u.State))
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
	c.commands, c.cancel, c.activeID, c.failure = commands, cancel, rec.ID, ""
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
				pending.Reply(platform.Result{}, errors.New("连接已结束"))
			default:
			}
			state := platform.Idle
			if ctx.Err() == nil && err != nil && !errors.Is(err, context.Canceled) {
				state = platform.Failed
				c.failure = err.Error()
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
	if id != "" {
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
	activeName := "当前网络"
	if activeRec, _, ok := c.recordByID(c.activeID); ok {
		activeName = activeRec.Name
	}
	activeID := c.activeID
	scroll := container.NewVScroll(bodyText(fmt.Sprintf("断开「%s」并连接「%s」？", activeName, rec.Name)))
	d := dialog.NewCustomConfirm("切换连接", "切换", "取消", scroll, func(ok bool) {
		if ok && !c.busy && c.activeID == activeID && c.update.State != platform.Stopping {
			c.stop(func() { c.start(rec) })
		}
	}, c.window)
	c.fitDialog(d, scroll)
	d.Show()
}

func (c *client) send(req platform.Request, reply func(platform.Result, error)) {
	if c.commands == nil || c.update.State == platform.Stopping {
		reply(platform.Result{}, errors.New("连接已结束"))
		return
	}
	command := platform.Command{Request: req, Reply: func(result platform.Result, err error) {
		fyne.Do(func() { reply(result, err) })
	}}
	select {
	case c.commands <- command:
	default:
		reply(platform.Result{}, errors.New("连接忙，请稍后重试"))
	}
}
