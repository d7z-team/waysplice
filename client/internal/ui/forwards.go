package ui

import (
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"gopkg.d7z.net/waysplice/client/internal/profile"
	"gopkg.d7z.net/waysplice/service"
	"gopkg.d7z.net/waysplice/service/localapi"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/widget"
)

func (c *client) forwardWarning(toHost bool, listen netip.Addr) string {
	switch {
	case toHost:
		return c.T("forward.exposed")
	case listen.IsValid() && !listen.IsLoopback():
		return c.T("forward.public")
	default:
		return ""
	}
}

func (c *client) forwardLabel(rule service.ForwardRule) fyne.CanvasObject {
	toHost := rule.Direction == service.ForwardMeshToHost
	direction := c.T("forward.toMesh")
	if toHost {
		direction = c.T("forward.toHost")
	}
	addr, _ := netip.ParseAddrPort(rule.Listen)
	line := bodyText(strings.ToUpper(rule.Protocol) + "  ·  " + direction + "\n" + rule.Listen + " → " + rule.Target)
	line.Selectable = true
	lines := container.NewVBox(line)
	if warning := c.forwardWarning(toHost, addr.Addr()); warning != "" {
		risk := bodyText(warning)
		risk.Importance = widget.WarningImportance
		lines.Add(risk)
	}
	return lines
}

func (c *client) editForward(rec profile.Record, index int, apply func(service.ForwardRule)) {
	title := c.T("forward.add")
	rule := service.ForwardRule{Direction: service.ForwardHostToMesh, Protocol: "tcp", Listen: "127.0.0.1:0"}
	if index >= 0 {
		title = c.T("forward.edit")
		rule = rec.Profile.Forwards[index]
	}
	listen, target := newAddressInput(), newAddressInput()
	automatic := widget.NewCheck(c.T("forward.auto"), func(on bool) {
		if on {
			listen.port.Hide()
		} else {
			listen.port.Show()
		}
	})
	risk := bodyText("")
	risk.Importance = widget.WarningImportance
	direction := widget.NewSelect([]string{c.T("forward.toMesh"), c.T("forward.toHost")}, nil)
	refreshWarning := func() {
		addr, _ := netip.ParseAddr(strings.TrimSpace(listen.ip.Text))
		if warning := c.forwardWarning(direction.SelectedIndex() == 1, addr); warning != "" {
			setLabelText(risk, warning)
			risk.Show()
		} else {
			risk.Hide()
		}
	}
	listen.ip.OnChanged = func(s string) {
		if port, ok := listen.splitAddress(s); ok {
			automatic.SetChecked(port == 0)
			return
		}
		refreshWarning()
	}
	target.ip.OnChanged = func(s string) { target.splitAddress(s) }

	proto := widget.NewRadioGroup([]string{"TCP", "UDP"}, nil)
	proto.Required, proto.Horizontal = true, true
	proto.SetSelected(strings.ToUpper(rule.Protocol))
	source, dest := bodyText(""), bodyText("")
	var meshIPs []string
	if rec.Info.Member.IPv4.IsValid() {
		meshIPs = []string{rec.Info.Member.IPv4.String(), rec.Info.Member.IPv6.String()}
	} else if ap, err := netip.ParseAddrPort(rule.Listen); err == nil && rule.Direction == service.ForwardMeshToHost && !slices.Contains(rec.Info.AnycastIPs, ap.Addr()) {
		meshIPs = append(meshIPs, ap.Addr().String())
	}
	for _, vip := range rec.Info.AnycastIPs {
		meshIPs = append(meshIPs, vip.String())
	}
	dual := c.T("forward.dual")
	if rec.Info.Member.IPv4.IsValid() {
		meshIPs = append(meshIPs, dual)
	} else {
		meshIPs = append([]string{dual}, meshIPs...)
	}
	mesh := widget.NewSelect(meshIPs, nil)
	mesh.OnChanged = func(value string) {
		if direction.SelectedIndex() == 1 && value == dual {
			automatic.SetChecked(false)
			automatic.Disable()
		} else {
			automatic.Enable()
		}
	}
	direction.OnChanged = func(string) {
		if direction.SelectedIndex() == 0 {
			source.SetText(c.T("forward.localListen"))
			dest.SetText(c.T("forward.meshTarget"))
			mesh.Hide()
			listen.ip.Show()
		} else {
			mesh.Show()
			listen.ip.Hide()
			source.SetText(c.T("forward.meshListen"))
			dest.SetText(c.T("forward.localTarget"))
		}
		refreshWarning()
		mesh.OnChanged(mesh.Selected)
	}
	mesh.SetSelectedIndex(0)
	if rule.Direction == service.ForwardMeshToHost {
		listen.ip.SetText("127.0.0.1")
		direction.SetSelectedIndex(1)
		if ap, err := netip.ParseAddrPort(rule.Listen); err == nil {
			mesh.SetSelected(ap.Addr().String())
			automatic.SetChecked(ap.Port() == 0)
			if ap.Port() != 0 {
				listen.port.SetText(strconv.Itoa(int(ap.Port())))
			}
		} else {
			mesh.SetSelected(dual)
			listen.port.SetText(strings.TrimPrefix(rule.Listen, ":"))
		}
	} else {
		direction.SetSelectedIndex(0)
		listen.ip.SetText(rule.Listen)
	}
	target.ip.SetText(rule.Target)
	form := container.NewVBox(direction, proto, source, listen.ip, mesh, risk, automatic, listen.port, dest, target.ip, target.port)
	e := c.edit(title, form)
	e.watch(direction, proto, listen.ip, mesh, automatic, listen.port, target.ip, target.port)
	e.submit.OnTapped = func() {
		dst, ok := target.address()
		if !ok {
			e.fail(c.T("forward.invalid"))
			return
		}
		rule.Protocol = strings.ToLower(proto.Selected)
		rule.Target = dst.String()
		port, ok := portNumber(listen.port.Text)
		if automatic.Checked {
			port = 0
		} else if !ok {
			e.fail(c.T("forward.check"))
			return
		}
		rule.Direction = service.ForwardHostToMesh
		address := strings.TrimSpace(listen.ip.Text)
		if direction.SelectedIndex() == 1 {
			rule.Direction = service.ForwardMeshToHost
			address = mesh.Selected
		}
		if rule.Direction == service.ForwardMeshToHost && address == dual {
			rule.Listen = ":" + strconv.Itoa(int(port))
		} else {
			ip, err := netip.ParseAddr(address)
			if err != nil {
				e.fail(c.T("forward.check"))
				return
			}
			rule.Listen = netip.AddrPortFrom(ip, port).String()
		}
		if err := rec.Info.ValidateForwards(replaceItem(rec.Profile.Forwards, index, rule)); err != nil {
			e.fail(c.T("forward.check") + "\n" + c.Explain(err))
			return
		}
		c.popPages(e.parent)
		apply(rule)
	}
}

func (c *client) forwardListeners(bindings []localapi.ForwardStatus) fyne.CanvasObject {
	view := container.NewVBox()
	for i, f := range bindings {
		if i > 0 {
			view.Add(widget.NewSeparator())
		}
		rule := service.ForwardRule{Direction: f.Direction, Protocol: f.Protocol, Listen: f.Listen.String(), Target: f.Target.String()}
		copyAddress := c.newCopyButton("", func() string { return rule.Listen })
		view.Add(container.NewBorder(nil, nil, nil, container.NewCenter(copyAddress), centerY(c.forwardLabel(rule))))
	}
	if len(bindings) == 1 {
		return view
	}
	return widget.NewAccordion(widget.NewAccordionItem(c.T("count.ports", len(bindings)), view))
}
