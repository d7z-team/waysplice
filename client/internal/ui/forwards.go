package ui

import (
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"gopkg.d7z.net/waysplice/client/internal/profile"
	"gopkg.d7z.net/waysplice/portmap"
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
	title := strings.ToUpper(rule.Protocol) + "  ·  " + direction
	if rule.ProxyProtocol != "" {
		title += "  ·  PROXY " + string(rule.ProxyProtocol)
	}
	line := bodyText(title + "\n" + rule.Listen + " → " + rule.Target)
	line.Selectable = true
	lines := container.NewVBox(line)
	addr, _ := netip.ParseAddrPort(rule.Listen)
	if warning := c.forwardWarning(toHost, addr.Addr()); warning != "" {
		risk := bodyText(warning)
		risk.Importance = widget.WarningImportance
		lines.Add(risk)
	}
	return lines
}

func (c *client) editForward(rec profile.Record, index int, apply func(service.ForwardRule)) {
	title := c.T("forward.add")
	initial := service.ForwardRule{Direction: service.ForwardHostToMesh, Protocol: "tcp", Listen: "127.0.0.1:0"}
	if index >= 0 {
		title = c.T("forward.edit")
		initial = rec.Profile.Forwards[index]
	}
	toHost := c.T("forward.toHost")
	direction := widget.NewSelect([]string{c.T("forward.toMesh"), toHost}, nil)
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
	refreshWarning := func() {
		addr, _ := netip.ParseAddr(strings.TrimSpace(listen.ip.Text))
		if warning := c.forwardWarning(direction.Selected == toHost, addr); warning != "" {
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

	off := c.T("label.off")
	hint := bodyText(c.T("forward.proxyHint"))
	proxy := widget.NewSelect(nil, func(value string) {
		if value == off {
			hint.Hide()
		} else {
			hint.Show()
		}
	})
	proxyField := container.NewVBox(container.NewBorder(nil, nil, widget.NewLabel("PROXY Protocol"), nil, proxy), hint)
	proto := widget.NewRadioGroup([]string{"TCP", "UDP"}, func(protocol string) {
		if protocol == "TCP" {
			proxy.SetOptions([]string{off, string(portmap.ProxyV1), string(portmap.ProxyV2)})
		} else {
			proxy.SetOptions([]string{off, string(portmap.ProxyV2)})
		}
		if proxy.SelectedIndex() < 0 {
			proxy.SetSelected(off)
		}
	})
	proto.Required, proto.Horizontal = true, true
	proto.SetSelected(strings.ToUpper(initial.Protocol))
	proxy.SetSelected(string(initial.ProxyProtocol))

	dual := c.T("forward.dual")
	bind, _ := netip.ParseAddrPort(initial.Listen)
	member := rec.Info.Member
	vips := addressStrings(rec.Info.AnycastIPs)
	var meshIPs []string
	switch {
	case member.IPv4.IsValid():
		meshIPs = slices.Concat([]string{member.IPv4.String(), member.IPv6.String()}, vips, []string{dual})
	case initial.Direction == service.ForwardMeshToHost && bind.IsValid() && !slices.Contains(rec.Info.AnycastIPs, bind.Addr()):
		meshIPs = append([]string{dual, bind.Addr().String()}, vips...)
	default:
		meshIPs = append([]string{dual}, vips...)
	}
	updateAutomatic := func(ip string) {
		if direction.Selected == toHost && ip == dual {
			automatic.SetChecked(false)
			automatic.Disable()
		} else {
			automatic.Enable()
		}
	}
	mesh := widget.NewSelect(meshIPs, updateAutomatic)
	mesh.SetSelectedIndex(0)
	source, dest := bodyText(""), bodyText("")
	direction.OnChanged = func(value string) {
		if value == toHost {
			source.SetText(c.T("forward.meshListen"))
			dest.SetText(c.T("forward.localTarget"))
			mesh.Show()
			listen.ip.Hide()
			proxyField.Show()
		} else {
			source.SetText(c.T("forward.localListen"))
			dest.SetText(c.T("forward.meshTarget"))
			mesh.Hide()
			listen.ip.Show()
			proxy.SetSelected(off)
			proxyField.Hide()
		}
		updateAutomatic(mesh.Selected)
		refreshWarning()
	}
	if initial.Direction == service.ForwardMeshToHost {
		listen.ip.SetText("127.0.0.1")
		direction.SetSelected(toHost)
		if bind.IsValid() {
			mesh.SetSelected(bind.Addr().String())
			automatic.SetChecked(bind.Port() == 0)
			if bind.Port() != 0 {
				listen.port.SetText(strconv.Itoa(int(bind.Port())))
			}
		} else {
			mesh.SetSelected(dual)
			listen.port.SetText(strings.TrimPrefix(initial.Listen, ":"))
		}
	} else {
		direction.SetSelectedIndex(0)
		listen.ip.SetText(initial.Listen)
	}
	target.ip.SetText(initial.Target)
	form := container.NewVBox(direction, proto, source, listen.ip, mesh, risk, automatic, listen.port, dest, target.ip, target.port, proxyField)
	e := c.edit(title, form)
	e.watch(direction, proto, listen.ip, mesh, automatic, listen.port, target.ip, target.port, proxy)
	e.submit.OnTapped = func() {
		dst, ok := target.address()
		if !ok {
			e.fail(c.T("forward.invalid"))
			return
		}
		port, ok := portNumber(listen.port.Text)
		if automatic.Checked {
			port = 0
		} else if !ok {
			e.fail(c.T("forward.check"))
			return
		}
		rule := service.ForwardRule{
			Direction: service.ForwardHostToMesh, Protocol: strings.ToLower(proto.Selected), Target: dst.String(),
		}
		address := strings.TrimSpace(listen.ip.Text)
		if direction.Selected == toHost {
			rule.Direction = service.ForwardMeshToHost
			address = mesh.Selected
			if proxy.Selected != off {
				rule.ProxyProtocol = portmap.ProxyProtocol(proxy.Selected)
			}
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
		rule := service.ForwardRule{
			Direction: f.Direction, Protocol: f.Protocol, Listen: f.Listen.String(), Target: f.Target.String(), ProxyProtocol: f.ProxyProtocol,
		}
		copyAddress := c.newCopyButton("", func() string { return rule.Listen })
		view.Add(container.NewBorder(nil, nil, nil, container.NewCenter(copyAddress), centerY(c.forwardLabel(rule))))
	}
	if len(bindings) == 1 {
		return view
	}
	return widget.NewAccordion(widget.NewAccordionItem(c.T("count.ports", len(bindings)), view))
}
