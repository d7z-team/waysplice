package ui

import (
	"context"
	"slices"
	"strings"

	"gopkg.d7z.net/waysplice/client/internal/platform"
	"gopkg.d7z.net/waysplice/client/internal/profile"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
)

// Keep parent content alive across nested pages, including its scroll and input state.
type page struct {
	c                    *client
	parent               *page
	content              *fyne.Container
	scroll               *container.Scroll
	submit, cancel, undo *widget.Button
	message              *widget.Label
	dirty                func() bool
	onClose              func()
	firstSubscriber      int
	onSaved              func(profile.Record)
	saveTemplate         func(profile.Record) error
	refreshPreferences   func()
	refreshSigning       func()
	caID                 string
	title                *widget.Label
	feedback             func(string)
}

func (c *client) edit(title string, body fyne.CanvasObject) *page {
	return c.openPage(title, body, true)
}

func (c *client) openPage(title string, body fyne.CanvasObject, editable bool, actions ...fyne.CanvasObject) *page {
	e := &page{
		c: c, parent: c.page, firstSubscriber: len(c.subscribers),
		scroll: container.NewVScroll(body),
	}
	label, notify := newFeedback()
	e.feedback = notify
	back := func() { c.leave(e.parent, func() {}) }
	var footer fyne.CanvasObject
	if editable {
		e.message = bodyText("")
		e.message.Importance = widget.DangerImportance
		e.message.Hide()
		e.cancel = widget.NewButton(c.T("action.cancel"), back)
		e.submit = widget.NewButton(c.T("action.ok"), nil)
		e.submit.Importance = widget.HighImportance
		e.undo = action(c.T("action.undo"), theme.ContentUndoIcon(), nil)
		e.undo.Hide()
		footer = container.NewVBox(e.undo, e.message, container.New(&actionLayout{equal: true}, e.cancel, e.submit))
	}
	trailing := container.NewHBox(centerY(label))
	for _, item := range actions {
		trailing.Add(item)
	}
	e.title = wrappedHeading(title)
	header := container.NewBorder(nil, nil, action("", theme.NavigateBackIcon(), back), trailing, centerY(e.title))
	e.content = container.NewBorder(header, footer, nil, nil, e.scroll)
	if c.main == nil {
		c.main = container.NewStack()
		if old := c.window.Content(); old != nil {
			c.main.Add(old)
		}
		c.setHomeContent(pad(12, 12, c.main))
	}
	cv := c.window.Canvas()
	cv.Unfocus()
	e.onClose = bindDismiss(cv, back)
	if n := len(c.main.Objects); n > 0 {
		c.main.Objects[n-1].Hide()
	}
	c.main.Add(e.content)
	c.page = e
	c.main.Refresh()
	return e
}

func (c *client) leave(keep *page, then func()) {
	if c.busy {
		return
	}
	for e := c.page; e != keep; e = e.parent {
		if e.dirty != nil && e.dirty() {
			c.confirm(c.T("edit.discard"), c.T("action.discard"), func() { c.popPages(keep); then() })
			return
		}
	}
	c.popPages(keep)
	then()
}

func (c *client) popPages(keep *page) {
	if c.page == keep {
		return
	}
	c.removePages(keep)
	if !c.applyPendingSettings() && c.page == nil && c.homeDirty {
		c.showHome()
	}
}

func (c *client) removePages(keep *page) {
	c.window.Canvas().Unfocus()
	for c.page != keep {
		e := c.page
		e.onClose()
		if e.refreshPreferences != nil || e.parent == nil && e.refreshSigning != nil {
			c.nav.selectSection(nil)
		}
		// Subscriptions follow the same stack order as the pages that own them.
		c.subscribers = slices.Delete(c.subscribers, e.firstSubscriber, len(c.subscribers))
		c.main.Remove(e.content)
		c.page = e.parent
	}
	if n := len(c.main.Objects); n > 0 {
		c.main.Objects[n-1].Show()
	}
	c.main.Refresh()
}

func (c *client) confirm(message, caption string, yes func()) {
	d := c.newDialog(caption, caption, bodyText(message))
	d.destructive = true
	d.submit.OnTapped = func() { d.close(); yes() }
	d.show()
}

func (e *page) fail(message string) {
	e.message.SetText(message)
	e.message.Show()
	e.content.Refresh()
}

func (e *page) bindDraft(rec profile.Record, next *profile.Record) func() {
	c := e.c
	e.dirty = func() bool { return rec.Edited(*next) }
	refresh := func() {
		caption := c.T("action.save")
		edited := e.dirty()
		if edited && rec.ID != "" && c.activeID == rec.ID && c.cancel != nil {
			switch rec.ChangeTo(*next) {
			case profile.Reconnect:
				caption = c.T("settings.reconnect")
			case profile.ApplyPaths, profile.ApplyFirewall, profile.ReplaceCertificates:
				caption = c.T("settings.apply")
			}
		}
		if e.submit.Text != caption {
			e.submit.SetText(caption)
		}
		if c.busy || !edited || c.update.State == platform.Stopping {
			e.submit.Disable()
		} else {
			e.submit.Enable()
		}
	}
	c.subscribe(refresh)
	e.submit.OnTapped = func() { e.saveDraft(*next) }
	return func() { e.message.Hide(); refresh() }
}

func (e *page) beginSave() bool {
	c := e.c
	if c.busy || e != c.page {
		return false
	}
	c.setBusy(true)
	c.window.Canvas().Unfocus()
	e.scroll.Hide()
	e.cancel.Disable()
	e.submit.Disable()
	e.undo.Disable()
	e.message.SetText(c.T("action.wait"))
	e.message.Show()
	return true
}

func (e *page) saveDraft(rec profile.Record) {
	if e.parent != nil && e.parent.saveTemplate != nil {
		if err := e.parent.saveTemplate(rec); err != nil {
			e.fail(e.c.Explain(err))
			return
		}
		e.c.popPages(e.parent)
		return
	}
	if !e.beginSave() {
		return
	}
	c := e.c
	go func() {
		err := rec.Inspect(context.Background())
		fyne.Do(func() {
			if err != nil {
				c.saveFailed(err)
				return
			}
			c.applyAndSave(rec)
		})
	}()
}

// Watch raw fields as well as validated values so invalid partial input is protected.
func (e *page) watch(controls ...fyne.CanvasObject) {
	values := make([]func() bool, 0, len(controls))
	for _, control := range controls {
		switch w := control.(type) {
		case *valueList:
			before := w.values()
			values = append(values, func() bool { return !slices.Equal(before, w.values()) })
		case *formEntry:
			before := w.Text
			values = append(values, func() bool { return before != w.Text })
		case *widget.Select:
			before := w.Selected
			values = append(values, func() bool { return before != w.Selected })
		case *widget.RadioGroup:
			before := w.Selected
			values = append(values, func() bool { return before != w.Selected })
		case *widget.CheckGroup:
			before := slices.Clone(w.Selected)
			values = append(values, func() bool { return !slices.Equal(before, w.Selected) })
		case *widget.Check:
			before := w.Checked
			values = append(values, func() bool { return before != w.Checked })
		}
	}
	e.dirty = func() bool {
		for _, changed := range values {
			if changed() {
				return true
			}
		}
		return false
	}
}

// Each edit allocates a new slice so a cancelled draft cannot alter the saved record.
func replaceItem[T any](items []T, index int, item T) []T {
	if index < 0 {
		return slices.Concat(items, []T{item})
	}
	out := slices.Clone(items)
	out[index] = item
	return out
}

func (e *page) restoreButton(draft *profile.Record, category profile.Category, refresh func()) *widget.Button {
	button := action(e.c.T("action.restore", e.c.T(string(category))), theme.HistoryIcon(), func() {
		if category != profile.Mode {
			e.undo.Hide()
		}
		draft.Restore(category)
		refresh()
	})
	if e.parent != nil && e.parent.saveTemplate != nil || button.MinSize().Width > e.c.window.Canvas().Size().Width-dp(48) {
		button.SetText(e.c.T("action.reset"))
	}
	return button
}

func (e *page) checkWarnings(warnings []string, next func()) {
	if len(warnings) == 0 {
		next()
		return
	}
	e.c.confirm(strings.Join(warnings, "\n"), e.submit.Text, next)
}

func editList[T any](e *page, add string, items []T, label func(T) fyne.CanvasObject, edit func(T, func(T)), set func([]T)) *fyne.Container {
	c := e.c
	open := func(i int) {
		var value T
		if i >= 0 {
			value = items[i]
		}
		edit(value, func(item T) { e.undo.Hide(); set(replaceItem(items, i, item)) })
	}
	box := editableRows(e, items, label, open, set)
	box.Add(action(c.T(add), theme.ContentAddIcon(), func() { open(-1) }))
	return box
}

func editableRows[T any](e *page, items []T, label func(T) fyne.CanvasObject, open func(int), set func([]T)) *fyne.Container {
	rows := make([]fyne.CanvasObject, 0, len(items))
	for i, item := range items {
		remove := action(e.c.T("action.delete"), theme.DeleteIcon(), func() {
			set(slices.Delete(slices.Clone(items), i, i+1))
			e.undo.OnTapped = func() { e.undo.Hide(); set(items) }
			e.undo.Show()
		})
		if open == nil {
			rows = append(rows, container.NewBorder(nil, nil, nil, remove, label(item)))
			continue
		}
		edit := action(e.c.T("action.edit"), theme.DocumentCreateIcon(), func() { open(i) })
		actions := container.New(&actionLayout{equal: true}, edit, remove)
		rows = append(rows, card(panel, container.NewVBox(label(item), actions)))
	}
	return container.NewVBox(rows...)
}
