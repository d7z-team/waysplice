package ui

import (
	"net/netip"
	"slices"
	"strings"

	"gopkg.d7z.net/waysplice/client/internal/profile"
	"gopkg.d7z.net/waysplice/service"
	"gopkg.d7z.net/waysplice/service/localapi"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/widget"
)

const (
	toMesh = "本机 → Mesh"
	toHost = "Mesh → 本机"
)

func forwardLabel(rule service.ForwardRule) fyne.CanvasObject {
	direction, warning := toMesh, ""
	if rule.Direction == "mesh_to_host" {
		direction, warning = toHost, "向获准的 Mesh 成员开放目标服务"
	} else if addr, err := netip.ParseAddrPort(rule.Listen); err == nil && !addr.Addr().IsLoopback() {
		warning = "其他设备可能访问此监听端口"
	}
	line := bodyText(strings.ToUpper(rule.Protocol) + "  ·  " + direction + "\n" + rule.Listen + " → " + rule.Target)
	line.Selectable = true
	lines := container.NewVBox(line)
	if warning != "" {
		risk := bodyText(warning)
		risk.Importance = widget.WarningImportance
		lines.Add(risk)
	}
	return lines
}

func (c *client) editForward(rec profile.Record, index int, apply func(service.ForwardRule)) {
	title := "添加转发"
	rule := service.ForwardRule{Direction: "host_to_mesh", Protocol: "tcp", Listen: "127.0.0.1:0"}
	if index >= 0 {
		title = "编辑转发"
		rule = rec.Profile.Forwards[index]
	}
	hostDefault := "127.0.0.1:0"
	meshDefault := netip.AddrPortFrom(rec.Info.Member.IPv4, 0).String()

	listen, target := widget.NewEntry(), widget.NewEntry()
	target.SetText(rule.Target)

	dirHint := bodyText("")
	errLabel := bodyText("")
	errLabel.Importance = widget.DangerImportance
	errLabel.Hide()

	direction := widget.NewSelect([]string{toMesh, toHost}, func(name string) {
		errLabel.Hide()
		cur := strings.TrimSpace(listen.Text)
		if name == toMesh {
			dirHint.SetText("将本机端口转发到 Mesh 内的服务。")
			if cur == "" || cur == meshDefault {
				listen.SetText(hostDefault)
			}
		} else {
			dirHint.SetText("向获准的 Mesh 成员开放本机或局域网服务。")
			if cur == "" || cur == hostDefault {
				listen.SetText(meshDefault)
			}
		}
	})
	if rule.Direction == "mesh_to_host" {
		direction.SetSelected(toHost)
	} else {
		direction.SetSelected(toMesh)
	}
	listen.SetText(rule.Listen)
	clearError := func(string) { errLabel.Hide() }
	listen.OnChanged, target.OnChanged = clearError, clearError
	proto := widget.NewRadioGroup([]string{"TCP", "UDP"}, clearError)
	proto.Required, proto.Horizontal = true, true
	proto.SetSelected(strings.ToUpper(rule.Protocol))
	listen.SetPlaceHolder("IP:端口，0 自动分配")
	target.SetPlaceHolder("IP:端口")

	form := container.NewVBox(
		direction,
		dirHint,
		proto,
		widget.NewLabel("监听地址（端口 0 自动分配）"),
		listen,
		widget.NewLabel("目标地址"),
		target,
		errLabel,
	)
	scroll := container.NewVScroll(form)
	d := dialog.NewCustom(title, "取消", scroll, c.window)
	save := widget.NewButton("确定", func() {
		rule.Direction = "host_to_mesh"
		if direction.Selected == toHost {
			rule.Direction = "mesh_to_host"
		}
		rule.Protocol = strings.ToLower(proto.Selected)
		rule.Listen, rule.Target = strings.TrimSpace(listen.Text), strings.TrimSpace(target.Text)
		rules := slices.Clone(rec.Profile.Forwards)
		if index >= 0 {
			rules[index] = rule
		} else {
			rules = append(rules, rule)
		}
		if err := rec.Info.ValidateForwards(rules); err != nil {
			if addr, e := netip.ParseAddrPort(rule.Target); e != nil || addr.Port() == 0 {
				errLabel.SetText("请输入有效的目标 IP 和非零端口")
			} else {
				errLabel.SetText("请检查监听地址、重复端口和目标地址。\n" + err.Error())
			}
			errLabel.Show()
			c.fitDialog(d, scroll)
			scroll.ScrollToBottom()
			return
		}
		d.Hide()
		apply(rule)
	})
	save.Importance = widget.HighImportance
	d.SetButtons([]fyne.CanvasObject{widget.NewButton("取消", d.Hide), save})
	c.fitDialog(d, scroll)
	d.Show()
}

func (c *client) listeners(view *fyne.Container, bindings []localapi.ForwardStatus) {
	view.RemoveAll()
	for i, f := range bindings {
		if i > 0 {
			view.Add(widget.NewSeparator())
		}
		rule := service.ForwardRule{Direction: f.Direction, Protocol: f.Protocol, Listen: f.Listen.String(), Target: f.Target.String()}
		copyAddress := newCopyButton(c.app, "", func() string { return rule.Listen })
		view.Add(container.NewBorder(nil, nil, nil, copyAddress, forwardLabel(rule)))
	}
}
