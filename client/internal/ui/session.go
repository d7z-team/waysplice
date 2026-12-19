package ui

import (
	"context"
	"errors"
	"slices"
	"time"

	"gopkg.d7z.net/waysplice/client/internal/i18n"
	"gopkg.d7z.net/waysplice/client/internal/platform"
	"gopkg.d7z.net/waysplice/client/internal/profile"
	"gopkg.d7z.net/waysplice/service"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/widget"
)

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

func (c *client) switchNetwork(rec profile.Record, key []byte, afterSave bool) {
	c.stop(func(err error) {
		if err != nil || c.busy {
			clear(key)
			return
		}
		c.start(rec, key, afterSave)
	})
}

func (c *client) start(rec profile.Record, key []byte, afterSave bool) {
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
		fyne.Do(func() { c.finishSession(ctx, err, afterSave) })
	}()
}

func (c *client) finishSession(ctx context.Context, err error, afterSave bool) {
	if !errors.Is(err, service.ErrDeviceCleanup) && (ctx.Err() != nil || errors.Is(err, context.Canceled)) {
		err = nil
	}
	c.cancel()
	clear(c.sessionKey)
	commands, next := c.commands, c.afterStop
	c.sessionKey, c.cancel, c.commands, c.afterStop = nil, nil, nil, nil
	c.activeID = ""
	select {
	case pending := <-commands:
		pending.Reply(platform.Result{}, i18n.Problem{Code: "error.ended"})
	default:
	}
	state := platform.Idle
	if err != nil {
		state = platform.Failed
		if afterSave && !c.history.snapshot.Node.Started {
			err = errors.Join(i18n.Problem{Code: "error.restart"}, err)
		}
	}
	c.history.failure = err
	c.showState(platform.Update{State: state})
	if next != nil {
		next(err)
	}
}

func (c *client) stop(after func(error)) {
	if c.cancel == nil {
		if after != nil {
			after(nil)
		}
		return
	}
	if after != nil {
		if pending := c.afterStop; pending != nil {
			pending(context.Canceled)
		}
		c.afterStop = after
	}
	c.showState(platform.Update{State: platform.Stopping})
	c.cancel()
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
		c.switchNetwork(rec, nil, false)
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
				c.switchNetwork(rec, key, false)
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

func (c *client) applyAndSave(rec profile.Record) {
	previous, _, found := c.recordByID(rec.ID)
	session := c.commands
	change := profile.SaveOnly
	if found && c.cancel != nil && rec.ID == c.activeID {
		change = previous.ChangeTo(rec)
	}
	update, live := platform.LiveUpdate(change, rec)
	finish := func(err error) {
		active := session != nil && session == c.commands && c.activeID == rec.ID
		if err == nil {
			c.recordSaved(rec)
			if active && change == profile.Reconnect && c.update.State != platform.Stopping {
				c.switchNetwork(rec, slices.Clone(c.sessionKey), true)
			}
			return
		}
		if !live || !active {
			c.saveFailed(err)
			return
		}
		rollback := func(_ platform.Result, restoreErr error) {
			if restoreErr != nil && session == c.commands {
				c.stop(nil)
				err = errors.Join(err, errors.New(c.T("error.restore")), restoreErr)
			}
			c.saveFailed(err)
		}
		// Disabling a newly enabled firewall requires a restart.
		restore, ok := platform.LiveUpdate(change, previous)
		if !ok {
			rollback(platform.Result{}, errors.New(c.T("error.reconnect")))
			return
		}
		c.send(restore, rollback)
	}
	persist := func() {
		err := c.store.Save(&rec)
		fyne.Do(func() { finish(err) })
	}
	if !live {
		go persist()
		return
	}
	c.send(update, func(_ platform.Result, err error) {
		if err != nil {
			c.saveFailed(err)
			return
		}
		go persist()
	})
}
