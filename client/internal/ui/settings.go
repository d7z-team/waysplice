package ui

import (
	"context"
	"slices"
	"strings"

	"gopkg.d7z.net/waysplice/client/internal/platform"
	"gopkg.d7z.net/waysplice/client/internal/profile"
	"gopkg.d7z.net/waysplice/service"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
)

func (c *client) settings(rec profile.Record) {
	if c.busy || c.update.State == platform.Stopping {
		return
	}
	draft := rec
	draft.Profile.Forwards = slices.Clone(rec.Profile.Forwards)
	servers, search := widget.NewEntry(), widget.NewEntry()
	servers.SetPlaceHolder("留空使用系统 DNS")
	search.SetPlaceHolder("可选，例如 corp.example")
	servers.SetText(strings.Join(rec.DNS.Servers, ", "))
	search.SetText(strings.Join(rec.DNS.Search, ", "))
	vpn := container.NewVBox(
		widget.NewLabel("DNS 服务器"), servers,
		widget.NewLabel("搜索域"), search,
		bodyText("多项用逗号分隔。DNS 地址须在 VPN 路由内。"),
	)

	mode := widget.NewRadioGroup([]string{"VPN", "端口转发"}, nil)
	mode.Horizontal, mode.Required = true, true
	mappings := container.NewVBox()
	add := widget.NewButtonWithIcon("添加转发", theme.ContentAddIcon(), nil)
	forward := container.NewVBox(add, mappings)
	errLabel := bodyText("")
	errLabel.Importance = widget.DangerImportance
	errLabel.Hide()
	scroll := container.NewVScroll(container.NewVBox(mode, vpn, forward, errLabel))
	d := dialog.NewCustom("连接设置", "取消", scroll, c.window)
	cancel := widget.NewButton("取消", d.Hide)
	save := widget.NewButton("保存", nil)
	save.Importance = widget.HighImportance
	d.SetButtons([]fyne.CanvasObject{cancel, save})
	updateCaption := func() {
		caption := "保存"
		if c.cancel != nil && c.activeID == rec.ID && rec.RequiresReconnect(draft) {
			caption = "保存并重连"
		}
		if save.Text != caption {
			save.SetText(caption)
		}
	}
	var closed bool
	unsubscribe := c.subscribe(updateCaption)
	d.SetOnClosed(func() { closed = true; unsubscribe() })

	var render func()
	render = func() {
		errLabel.Hide()
		mappings.RemoveAll()
		if len(draft.Profile.Forwards) == 0 {
			mappings.Add(bodyText("暂无规则。添加转发后，即可在本机与 Mesh 之间转发 TCP 或 UDP 流量。"))
		}
		for i, rule := range draft.Profile.Forwards {
			edit := action("编辑", theme.DocumentCreateIcon(), func() {
				if c.busy {
					return
				}
				c.editForward(draft, i, func(next service.ForwardRule) {
					draft.Profile.Forwards[i] = next
					render()
				})
			})
			del := action("删除", theme.DeleteIcon(), func() {
				if c.busy {
					return
				}
				draft.Profile.Forwards = slices.Delete(draft.Profile.Forwards, i, i+1)
				render()
			})
			mappings.Add(card(panel, container.NewVBox(forwardLabel(rule), container.NewHBox(edit, del))))
		}
		updateCaption()
		c.fitDialog(d, scroll)
	}
	add.OnTapped = func() {
		c.editForward(draft, -1, func(next service.ForwardRule) {
			draft.Profile.Forwards = append(draft.Profile.Forwards, next)
			render()
			scroll.ScrollToBottom()
		})
	}
	mode.OnChanged = func(value string) {
		errLabel.Hide()
		if value == "VPN" {
			draft.Profile.Mode = service.ModeVPN
			forward.Hide()
			vpn.Show()
			updateCaption()
			c.fitDialog(d, scroll)
		} else {
			draft.Profile.Mode = service.ModeForward
			vpn.Hide()
			forward.Show()
			render()
		}
		scroll.ScrollToTop()
	}
	if rec.Profile.Mode == service.ModeForward {
		mode.SetSelected("端口转发")
	} else {
		mode.SetSelected("VPN")
	}
	updateDNS := func(string) {
		errLabel.Hide()
		draft.DNS = profile.ParseDNS(servers.Text, search.Text)
		if dns, err := draft.DNS.Validate(rec.Info.Routes); err == nil {
			draft.DNS = dns
		}
		updateCaption()
	}
	servers.OnChanged, search.OnChanged = updateDNS, updateDNS

	save.OnTapped = func() {
		if c.busy || c.update.State == platform.Stopping {
			return
		}
		next := draft
		if next.Profile.Mode == service.ModeForward {
			if _, err := next.DNS.Validate(next.Info.Routes); err != nil {
				next.DNS = rec.DNS
			}
		}
		next.Profile.Forwards = slices.Clone(draft.Profile.Forwards)
		errLabel.Hide()
		c.setBusy(true)
		controls := []fyne.Disableable{mode, servers, search, add, save, cancel}
		for _, control := range controls {
			control.Disable()
		}
		go func() {
			err := next.Inspect(context.Background())
			fyne.Do(func() {
				c.setBusy(false)
				if closed {
					return
				}
				if err != nil {
					for _, control := range controls {
						control.Enable()
					}
					errLabel.SetText(err.Error())
					errLabel.Show()
					c.fitDialog(d, scroll)
					scroll.ScrollToBottom()
					return
				}
				d.Hide()
				c.save(next, false)
			})
		}()
	}
	d.Show()
}
