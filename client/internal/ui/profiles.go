package ui

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"gopkg.d7z.net/waysplice/client/internal/platform"
	"gopkg.d7z.net/waysplice/client/internal/profile"
	"gopkg.d7z.net/waysplice/service"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/storage"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
)

func (c *client) manageNetwork(anchor fyne.CanvasObject) {
	if c.busy || c.update.State == platform.Stopping {
		return
	}
	rec, ok := c.viewedRecord()
	if !ok {
		return
	}
	isActive := c.cancel != nil && c.activeID == rec.ID
	delLabel := "删除网络"
	if isActive {
		delLabel = "断开后可删除"
	}

	if !c.mobile && anchor != nil {
		items := []*fyne.MenuItem{
			fyne.NewMenuItem("重命名", func() { c.renameNetwork(rec) }),
		}
		if len(rec.CSR) == 0 {
			items = append(items, fyne.NewMenuItem("替换证书", func() { c.importFile(&rec) }))
		}
		delItem := fyne.NewMenuItem(delLabel, func() { c.deleteNetwork(rec) })
		delItem.Disabled = isActive
		items = append(items, fyne.NewMenuItemSeparator(), delItem)

		pop := widget.NewPopUpMenu(fyne.NewMenu("", items...), c.window.Canvas())
		pos := fyne.CurrentApp().Driver().AbsolutePositionForObject(anchor)
		pop.ShowAtPosition(fyne.NewPos(pos.X+anchor.Size().Width-pop.MinSize().Width, pos.Y+anchor.Size().Height+4))
		return
	}

	actions := container.NewVBox()
	d := dialog.NewCustom("网络管理", "关闭", actions, c.window)
	actions.Add(action("重命名", theme.DocumentIcon(), func() {
		d.Hide()
		c.renameNetwork(rec)
	}))
	if len(rec.CSR) == 0 {
		actions.Add(action("替换证书", theme.FolderOpenIcon(), func() { d.Hide(); c.importFile(&rec) }))
	}
	del := action(delLabel, theme.DeleteIcon(), func() {
		d.Hide()
		c.deleteNetwork(rec)
	})
	if isActive {
		del.Disable()
	}
	actions.Add(del)
	d.Resize(fyne.NewSize(min(340, c.dialogSize(0).Width), d.MinSize().Height))
	d.Show()
}

func validateNetworkName(name *widget.Entry, submit *widget.Button) {
	name.Validator = func(value string) error {
		if !profile.ValidName(strings.TrimSpace(value)) {
			return errors.New("请输入 1 至 128 个字符的网络名称")
		}
		return nil
	}
	name.OnChanged = func(value string) {
		if name.Validator(value) != nil {
			submit.Disable()
		} else {
			submit.Enable()
		}
	}
	name.OnChanged(name.Text)
}

func (c *client) renameNetwork(rec profile.Record) {
	name := widget.NewEntry()
	name.SetText(rec.Name)
	scroll := container.NewVScroll(container.NewVBox(widget.NewLabel("网络名称"), name))
	d := dialog.NewCustom("重命名", "取消", scroll, c.window)
	save := widget.NewButton("保存", func() {
		rec.Name = strings.TrimSpace(name.Text)
		d.Hide()
		c.save(rec, false)
	})
	save.Importance = widget.HighImportance
	validateNetworkName(name, save)
	d.SetButtons([]fyne.CanvasObject{widget.NewButton("取消", d.Hide), save})
	c.fitDialog(d, scroll)
	d.Show()
	c.window.Canvas().Focus(name)
}

func (c *client) deleteNetwork(rec profile.Record) {
	if c.cancel != nil && c.activeID == rec.ID {
		return
	}
	message := container.NewVScroll(bodyText(fmt.Sprintf("将删除「%s」的本机配置和私钥，此操作无法撤销。", rec.Name)))
	d := dialog.NewCustomConfirm("删除网络", "删除", "取消", message, func(ok bool) {
		if !ok || c.busy || c.activeID == rec.ID {
			return
		}
		if err := c.store.Delete(rec.ID); err != nil {
			c.details("删除失败", bodyText(err.Error()))
			return
		}
		_, idx, found := c.recordByID(rec.ID)
		if !found {
			return
		}
		c.records = slices.Delete(c.records, idx, idx+1)
		nextID := ""
		if len(c.records) > 0 {
			nextID = c.records[min(idx, len(c.records)-1)].ID
		}
		if c.eventsID == rec.ID {
			c.failure = ""
			c.eventsID = ""
			c.events = nil
		}
		c.selectNetwork(nextID)
	}, c.window)
	d.SetConfirmImportance(widget.DangerImportance)
	c.fitDialog(d, message)
	d.Show()
}

func (c *client) newRequest() {
	if c.busy || c.update.State == platform.Stopping {
		return
	}
	name := widget.NewEntry()
	name.SetPlaceHolder("例如：公司内网")
	keyOptions := []string{
		"ed25519 (推荐)",
		"p256",
		"rsa",
		"ml-dsa-44 (抗量子)",
		"ml-dsa-65 (抗量子)",
		"ml-dsa-87 (抗量子)",
	}
	key := widget.NewSelect(keyOptions, nil)
	key.SetSelected(keyOptions[0])

	errLabel := bodyText("")
	errLabel.Importance = widget.DangerImportance
	errLabel.Hide()

	form := container.NewVBox(
		widget.NewLabel("网络名称"),
		name,
		widget.NewLabel("密钥算法"),
		key,
		errLabel,
	)
	var closed bool
	scroll := container.NewVScroll(form)
	d := dialog.NewCustom("创建申请", "取消", scroll, c.window)
	d.SetOnClosed(func() { closed = true })

	cancelBtn := widget.NewButton("取消", d.Hide)
	var createBtn *widget.Button
	createBtn = widget.NewButton("创建", func() {
		if c.busy {
			return
		}
		errLabel.Hide()
		network := name.Text
		algorithm := strings.Fields(key.Selected)[0]
		c.setBusy(true)
		createBtn.Disable()
		name.Disable()
		key.Disable()
		cancelBtn.Disable()
		go func() {
			rec, err := profile.NewRequest(network, algorithm)
			fyne.Do(func() {
				c.setBusy(false)
				if closed {
					return
				}
				createBtn.Enable()
				name.Enable()
				key.Enable()
				cancelBtn.Enable()
				if err != nil {
					errLabel.SetText(err.Error())
					errLabel.Show()
					c.fitDialog(d, scroll)
					scroll.ScrollToBottom()
					return
				}
				d.Hide()
				c.save(rec, false)
			})
		}()
	})
	createBtn.Importance = widget.HighImportance
	validateNetworkName(name, createBtn)
	d.SetButtons([]fyne.CanvasObject{cancelBtn, createBtn})
	c.fitDialog(d, scroll)
	d.Show()
	c.window.Canvas().Focus(name)
}

func (c *client) importFile(previous *profile.Record) {
	if c.busy || c.update.State == platform.Stopping {
		return
	}
	picker := dialog.NewFileOpen(func(reader fyne.URIReadCloser, err error) {
		if err != nil {
			c.details("打开配置失败", bodyText(err.Error()))
			return
		}
		if reader == nil {
			return
		}
		c.setBusy(true)
		go func() {
			rec, err := profile.Import(context.Background(), reader, previous)
			_ = reader.Close()
			fyne.Do(func() {
				c.setBusy(false)
				if err != nil {
					c.details("导入失败", bodyText(err.Error()))
					return
				}
				c.confirmImport(rec, previous != nil && len(previous.CSR) == 0)
			})
		}()
	}, c.window)
	// Android document providers may not assign a MIME type to .waysplice files.
	if !c.mobile {
		picker.SetFilter(storage.NewExtensionFileFilter([]string{".waysplice", ".zip"}))
	}
	picker.Resize(c.dialogSize(0))
	picker.Show()
}

func (c *client) confirmImport(rec profile.Record, replacement bool) {
	title := "核对网络与根指纹"
	view := container.NewVBox(bodyText(routeScope(rec)))
	name := widget.NewEntry()
	name.SetText(rec.Name)
	if replacement {
		title = "核对新证书与授权"
	} else {
		view.Add(widget.NewLabel("本地显示名称"))
		view.Add(name)
		view.Add(c.fingerprint("根证书", rec.Info.Root))
	}
	view.Add(identityFields(rec))
	if rec.Profile.Mode == service.ModeForward {
		for _, rule := range rec.Profile.Forwards {
			view.Add(forwardLabel(rule))
		}
		view.Add(widget.NewLabel("可达网段"))
	} else {
		view.Add(widget.NewLabel("路由"))
	}
	view.Add(routeListView(rec))
	scroll := container.NewVScroll(view)
	d := dialog.NewCustom(title, "取消", scroll, c.window)
	confirm := widget.NewButton("确认导入", func() {
		if c.busy || c.update.State == platform.Stopping {
			return
		}
		rec.Name = strings.TrimSpace(name.Text)
		d.Hide()
		c.save(rec, replacement && c.cancel != nil && c.activeID == rec.ID)
	})
	confirm.Importance = widget.HighImportance
	if !replacement {
		validateNetworkName(name, confirm)
	}
	d.SetButtons([]fyne.CanvasObject{widget.NewButton("取消", d.Hide), confirm})
	c.fitDialog(d, scroll)
	d.Show()
}

func (c *client) save(rec profile.Record, reload bool) {
	c.setBusy(true)
	persist := func() {
		err := c.store.Save(rec)
		fyne.Do(func() {
			c.setBusy(false)
			if err != nil {
				if reload {
					c.stop(nil)
				}
				c.details("保存失败", bodyText(err.Error()))
				return
			}
			previous, i, found := c.recordByID(rec.ID)
			reconnect := found && previous.RequiresReconnect(rec)
			if found {
				c.records[i] = rec
				if c.eventsID == rec.ID && (reconnect || !slices.Equal(previous.Profile.Grant, rec.Profile.Grant) || !slices.Equal(previous.Profile.Node, rec.Profile.Node)) {
					c.failure = ""
				}
			} else {
				c.records = append(c.records, rec)
			}
			c.sortRecords()
			if reconnect && c.cancel != nil && c.activeID == rec.ID && c.update.State != platform.Stopping {
				c.stop(func() {
					c.selectNetwork(rec.ID)
					c.start(rec)
				})
			} else {
				c.selectNetwork(rec.ID)
			}
		})
	}
	if !reload {
		go persist()
		return
	}
	c.send(platform.Request{Node: rec.Profile.Node, Grant: rec.Profile.Grant}, func(_ platform.Result, err error) {
		if err != nil {
			c.setBusy(false)
			c.details("替换证书失败", bodyText(err.Error()))
			return
		}
		go persist()
	})
}

func (c *client) export(filename string, data []byte) {
	d := dialog.NewFileSave(func(out fyne.URIWriteCloser, err error) {
		if err != nil {
			c.details("导出失败", bodyText(err.Error()))
			return
		}
		if out == nil {
			return
		}
		n, err := out.Write(data)
		if n != len(data) && err == nil {
			err = io.ErrShortWrite
		}
		if err = errors.Join(err, out.Close()); err != nil {
			c.details("导出失败", bodyText(err.Error()))
			return
		}
		c.details("导出成功", bodyText("已保存文件 "+out.URI().Name()))
	}, c.window)
	d.SetFileName(filename)
	d.Resize(c.dialogSize(0))
	d.Show()
}
