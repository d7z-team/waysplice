package ui

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"

	"gopkg.d7z.net/waysplice/client/internal/profile"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
)

func (n *navigation) networkList() fyne.CanvasObject {
	c := n.client
	if c.collapsed == nil {
		c.collapsed = map[string]bool{}
	}
	type entry struct {
		row  *themedCard
		text string
	}
	groups := map[string][]entry{}
	ungrouped := c.T("group.none")
	for _, rec := range c.records {
		row := n.networkRow(rec)
		if rec.ID == c.viewingID {
			row.bg = selected
			n.current = row
		}
		text := strings.ToLower(cmp.Or(rec.Group, ungrouped) + " " + rec.Name + " " + rec.Info.Member.Network)
		groups[rec.Group] = append(groups[rec.Group], entry{row, text})
	}
	names := slices.Sorted(maps.Keys(groups))
	if len(names) > 1 && names[0] == "" {
		names = append(names[1:], "")
	}
	body := container.NewVBox()
	search := newFormEntry()
	search.SetPlaceHolder(c.T("group.search"))
	search.OnChanged = func(text string) {
		query := strings.ToLower(strings.TrimSpace(text))
		var visible []fyne.CanvasObject
		for _, name := range names {
			var matches []fyne.CanvasObject
			for _, item := range groups[name] {
				if strings.Contains(item.text, query) {
					matches = append(matches, item.row)
				}
			}
			if len(matches) == 0 {
				continue
			}
			if len(names) > 1 || name != "" {
				label := cmp.Or(name, ungrouped)
				closed := query == "" && c.collapsed[name]
				icon := theme.MoveDownIcon()
				if closed {
					icon = theme.NavigateNextIcon()
				}
				header := newRowButton(label, icon, func() {
					c.collapsed[name] = !closed
					search.OnChanged(search.Text)
				})
				if query != "" {
					header.Disable()
				}
				text := widget.NewLabel(fmt.Sprintf("%s · %d", label, len(matches)))
				text.Truncation = fyne.TextTruncateEllipsis
				var menu fyne.CanvasObject
				if name != "" {
					menu = n.groupMenu(name)
				}
				visible = append(visible, container.NewBorder(nil, nil, nil, menu, c.compactRow(header, container.NewVBox(text))))
				if closed {
					continue
				}
			}
			visible = append(visible, matches...)
		}
		if len(visible) == 0 {
			visible = append(visible, bodyText(c.T("label.none")))
		}
		body.Objects = visible
		body.Refresh()
	}
	search.OnChanged("")
	n.list = container.NewVScroll(body)
	n.list.SetMinSize(fyne.NewSize(0, dp(56)))
	return container.NewBorder(search, nil, nil, nil, n.list)
}

func (n *navigation) groupMenu(name string) *rowButton {
	c := n.client
	var more *rowButton
	more = newRowButton(c.T("group.manage"), theme.MoreVerticalIcon(), func() {
		var records []profile.Record
		for _, rec := range c.records {
			if rec.Group == name {
				records = append(records, rec)
			}
		}
		rename := fyne.NewMenuItemWithIcon(c.T("group.rename"), theme.DocumentCreateIcon(), func() {
			n.dismiss()
			c.leave(nil, func() { c.groupForm(records, true) })
		})
		dissolve := fyne.NewMenuItemWithIcon(c.T("group.dissolve"), theme.FolderOpenIcon(), func() {
			n.dismiss()
			c.leave(nil, func() {
				c.confirm(c.T("group.confirm", name), c.T("group.dissolve"), func() { c.moveGroup(records, "") })
			})
		})
		c.showMenu(more, []*fyne.MenuItem{rename, dissolve}, false)
	})
	return more
}

func (c *client) groupForm(records []profile.Record, rename bool) {
	current := records[0].Group
	name := entryWithText(current)
	title := "group.move"
	body := container.NewVBox()
	if rename {
		title = "group.rename"
	} else {
		body.Add(wrappedHeading(records[0].Name))
		body.Add(monoText("networks/" + records[0].ID + "/"))
		groups := map[string]bool{}
		for _, r := range c.records {
			if r.Group != "" {
				groups[r.Group] = true
			}
		}
		names := slices.Sorted(maps.Keys(groups))
		if len(names) > 0 {
			choose := widget.NewSelect(names, name.SetText)
			choose.PlaceHolder = c.T("group.choose")
			body.Add(choose)
		}
		body.Add(action(c.T("group.none"), theme.FolderOpenIcon(), func() { name.SetText("") }))
	}
	name.SetPlaceHolder(c.T("group.new"))
	body.Add(name)
	e := c.edit(c.T(title), body)
	e.watch(name)
	if rename {
		c.validateDisplayName(name, e.submit, current)
	}
	e.submit.OnTapped = func() {
		group := strings.TrimSpace(name.Text)
		if group == current {
			c.popPages(e.parent)
			return
		}
		if rename {
			for _, r := range c.records {
				if group == r.Group {
					e.fail(c.T("error.duplicate"))
					return
				}
			}
		}
		c.moveGroup(records, group)
	}
}

func (c *client) moveGroup(records []profile.Record, name string) {
	if c.busy {
		return
	}
	readInput(c, "network.saveFailed", func() ([]profile.Record, error) {
		return c.store.SetGroup(records, name)
	}, func(updated []profile.Record) error {
		byID := make(map[string]int, len(updated))
		for i := range updated {
			byID[updated[i].ID] = i
		}
		for i := range c.records {
			if j, ok := byID[c.records[i].ID]; ok {
				c.records[i] = updated[j]
			}
		}
		delete(c.collapsed, name)
		if c.page == nil {
			c.showHome()
		} else {
			c.homeDirty = true
			c.popPages(nil)
		}
		c.showFeedback("action.saved")
		return nil
	})
}
