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
	"fyne.io/fyne/v2/widget"
)

func (c *client) forwardLabel(rule service.ForwardRule) fyne.CanvasObject {
	direction, warning := c.T("forward.toMesh"), ""
	if rule.Direction == "mesh_to_host" {
		direction, warning = c.T("forward.toHost"), c.T("forward.exposed")
	} else if addr, err := netip.ParseAddrPort(rule.Listen); err == nil && !addr.Addr().IsLoopback() {
		warning = c.T("forward.public")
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
	title := c.T("forward.add")
	rule := service.ForwardRule{Direction: "host_to_mesh", Protocol: "tcp", Listen: "127.0.0.1:0"}
	if index >= 0 {
		title = c.T("forward.edit")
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

	direction := widget.NewSelect([]string{c.T("forward.toMesh"), c.T("forward.toHost")}, nil)
	direction.OnChanged = func(string) {
		errLabel.Hide()
		cur := strings.TrimSpace(listen.Text)
		if direction.SelectedIndex() == 0 {
			dirHint.SetText(c.T("forward.localHint"))
			if cur == "" || cur == meshDefault {
				listen.SetText(hostDefault)
			}
		} else {
			dirHint.SetText(c.T("forward.meshHint"))
			if cur == "" || cur == hostDefault {
				listen.SetText(meshDefault)
			}
		}
	}
	if rule.Direction == "mesh_to_host" {
		direction.SetSelectedIndex(1)
	} else {
		direction.SetSelectedIndex(0)
	}
	listen.SetText(rule.Listen)
	clearError := func(string) { errLabel.Hide() }
	listen.OnChanged, target.OnChanged = clearError, clearError
	proto := widget.NewRadioGroup([]string{"TCP", "UDP"}, clearError)
	proto.Required, proto.Horizontal = true, true
	proto.SetSelected(strings.ToUpper(rule.Protocol))
	listen.SetPlaceHolder(c.T("forward.auto"))
	target.SetPlaceHolder(c.T("forward.address"))

	form := container.NewVBox(
		direction,
		dirHint,
		proto,
		widget.NewLabel(c.T("forward.listen")),
		listen,
		widget.NewLabel(c.T("forward.target")),
		target,
		errLabel,
	)
	d := c.newEditDialog(title, c.T("action.ok"), form)
	d.submit.OnTapped = func() {
		rule.Direction = "host_to_mesh"
		if direction.SelectedIndex() == 1 {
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
				errLabel.SetText(c.T("forward.invalid"))
			} else {
				errLabel.SetText(c.T("forward.check") + "\n" + c.Explain(err))
			}
			errLabel.Show()
			c.fitDialog(d, d.scroll)
			d.scroll.ScrollToBottom()
			return
		}
		d.Hide()
		apply(rule)
	}
	c.fitDialog(d, d.scroll)
	c.showDialog(d)
}

func (c *client) listeners(view *fyne.Container, bindings []localapi.ForwardStatus) {
	view.RemoveAll()
	for i, f := range bindings {
		if i > 0 {
			view.Add(widget.NewSeparator())
		}
		rule := service.ForwardRule{Direction: f.Direction, Protocol: f.Protocol, Listen: f.Listen.String(), Target: f.Target.String()}
		copyAddress := c.newCopyButton("", func() string { return rule.Listen })
		view.Add(container.NewBorder(nil, nil, nil, copyAddress, c.forwardLabel(rule)))
	}
}
