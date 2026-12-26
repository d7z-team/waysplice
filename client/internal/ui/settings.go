package ui

import (
	"net/netip"
	"slices"
	"time"

	"gopkg.d7z.net/waysplice/client/internal/platform"
	"gopkg.d7z.net/waysplice/client/internal/profile"
	"gopkg.d7z.net/waysplice/portmap"
	"gopkg.d7z.net/waysplice/service"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
)

func (c *client) dnsFields(next *profile.Record, routes func() []netip.Prefix, changed func()) (fyne.CanvasObject, func() error) {
	servers := &valueList{Container: container.NewVBox(), c: c, ordered: true, placeholder: c.T("dns.add"), normalize: func(s string) (string, error) {
		return profile.DNSServer(s, routes())
	}}
	search := &valueList{Container: container.NewVBox(), c: c, ordered: true, placeholder: c.T("dns.optional"), normalize: profile.SearchDomain}
	updateDNS := func() {
		next.DNS = profile.DNS{Servers: servers.values(), Search: search.values()}
		changed()
	}
	servers.changed, search.changed = updateDNS, updateDNS
	servers.reset(next.DNS.Servers)
	search.reset(next.DNS.Search)
	reset := action(c.T("dns.system"), theme.HistoryIcon(), func() {
		servers.reset(nil)
		search.reset(nil)
		updateDNS()
	})
	body := container.NewVBox(widget.NewLabel(c.T("dns.servers")), servers.Container, widget.NewLabel(c.T("dns.search")), search.Container, reset)
	return body, func() error {
		updateDNS()
		_, err := next.DNS.Validate(routes())
		return err
	}
}

func (c *client) connectionSettings(rec profile.Record) {
	if c.busy || c.update.State == platform.Stopping {
		return
	}
	draft := rec
	body := container.NewVBox()
	e := c.edit(c.T("settings.title"), body)
	changed := e.bindDraft(rec, &draft)
	vpn, validate := c.dnsFields(&draft, func() []netip.Prefix { return rec.Info.Routes }, changed)
	mode := widget.NewRadioGroup([]string{"VPN", c.T("network.forward")}, nil)
	mode.Required = true
	mode.Horizontal = 2*mode.MinSize().Width <= dp(288)
	mappings := container.NewStack()
	var renderForwards func()
	setForwards := func(rules []service.ForwardRule) {
		draft.Profile.Forwards = rules
		renderForwards()
		changed()
	}
	edit := func(index int) {
		c.editForward(draft, index, func(rule service.ForwardRule) {
			e.undo.Hide()
			setForwards(replaceItem(draft.Profile.Forwards, index, rule))
			if index < 0 {
				e.scroll.ScrollToBottom()
			}
		})
	}
	add := widget.NewButtonWithIcon(c.T("forward.add"), theme.ContentAddIcon(), func() { edit(-1) })
	reset := e.restoreButton(&draft, profile.Forwards, func() {
		renderForwards()
		changed()
	})
	forward := container.NewVBox(add, mappings, reset)
	timeouts := container.NewVBox()
	units := append([]numericUnit{{"min", int64(time.Minute)}}, durationUnits...)
	tcp := c.number(timeouts, "forward.tcpIdle", "", units)
	udp := c.number(timeouts, "forward.udpIdle", "", units)
	setTimeouts := func() {
		values := draft.Settings().Forwarding
		tcp.set(int64(values.TCPIdleTimeout))
		udp.set(int64(values.UDPIdleTimeout))
	}
	setTimeouts()
	timeouts.Add(e.restoreButton(&draft, profile.Forwarding, setTimeouts))
	advanced := widget.NewAccordion(widget.NewAccordionItem(c.T("forward.timeouts"), timeouts))
	forward.Add(advanced)
	var timeoutError string
	e.dirty = func() bool { return timeoutError != "" || rec.Edited(draft) }
	updateTimeouts := func(string) {
		timeoutError = c.readNumbers(tcp, udp)
		if timeoutError == "" {
			draft.Profile.Overrides.Forwarding = &service.Forwarding{
				TCPIdleTimeout: time.Duration(tcp.parsed), UDPIdleTimeout: time.Duration(udp.parsed),
			}
		}
		changed()
	}
	tcp.bindDuration(portmap.DefaultTCPIdleTimeout, updateTimeouts)
	udp.bindDuration(portmap.DefaultUDPIdleTimeout, updateTimeouts)
	renderForwards = func() {
		rules := draft.Profile.Forwards
		mappings.RemoveAll()
		mappings.Add(editableRows(e, rules, c.forwardLabel, edit, setForwards))
		if slices.Equal(draft.Base.Forwards, rules) {
			reset.Hide()
		} else {
			reset.Show()
		}
	}
	selectMode := func(value string) {
		if value == service.ModeForward {
			mode.SetSelected(mode.Options[1])
		} else {
			mode.SetSelected(mode.Options[0])
		}
	}
	restoreMode := e.restoreButton(&draft, profile.Mode, func() { selectMode(draft.Profile.Mode) })
	body.Add(mode)
	body.Add(restoreMode)
	body.Add(vpn)
	body.Add(forward)
	mode.OnChanged = func(value string) {
		if value == mode.Options[0] {
			draft.Profile.Mode = service.ModeVPN
			forward.Hide()
			if e.parent != nil && e.parent.saveTemplate != nil {
				vpn.Hide()
			} else {
				vpn.Show()
			}
		} else {
			draft.Profile.Mode = service.ModeForward
			vpn.Hide()
			if len(mappings.Objects) == 0 {
				renderForwards()
			}
			forward.Show()
		}
		if draft.Base.Mode == "" || draft.Profile.Mode == draft.Base.Mode {
			restoreMode.Hide()
		} else {
			restoreMode.Show()
		}
		changed()
		e.scroll.ScrollToTop()
	}
	selectMode(rec.Profile.Mode)
	e.submit.OnTapped = func() {
		if timeoutError != "" {
			selectMode(service.ModeForward)
			advanced.Open(0)
			e.fail(timeoutError)
			return
		}
		if err := validate(); err != nil {
			if draft.Profile.Mode == service.ModeForward {
				c.confirm(c.Explain(err)+"\n"+c.T("dns.discard"), c.T("action.discard"), func() { next := draft; next.DNS = rec.DNS; e.saveDraft(next) })
				return
			}
			e.fail(c.Explain(err))
			return
		}
		e.checkWarnings(c.defaultRouteWarnings(rec, draft), func() { e.saveDraft(draft) })
	}
}
