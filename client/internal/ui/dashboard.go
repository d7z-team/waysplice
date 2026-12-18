package ui

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"gopkg.d7z.net/waysplice/client/internal/platform"
	"gopkg.d7z.net/waysplice/client/internal/profile"
	"gopkg.d7z.net/waysplice/service"
	"gopkg.d7z.net/waysplice/service/localapi"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
)

func (c *client) dashboard(content *fyne.Container, r profile.Record) {
	status := heading("")
	status.Wrapping = fyne.TextWrapWord
	hint := bodyText("")
	failure := bodyText("")
	failure.Importance = widget.DangerImportance
	toggle := widget.NewButton("", func() {
		switch {
		case c.cancel != nil && c.activeID == r.ID:
			c.stop(nil)
		case !time.Now().Before(minExpiry(r)):
			c.importFile(&r)
		default:
			c.connectRecord(r)
		}
	})
	spinner := widget.NewActivity()
	stateIcon := widget.NewIcon(theme.LoginIcon())
	indicator := container.NewCenter(container.NewStack(stateIcon, spinner))
	var summary *fyne.Container
	if c.mobile {
		summary = container.NewVBox(container.NewBorder(nil, nil, indicator, nil, status), hint, failure, toggle)
	} else {
		summary = container.New(layout.NewCustomPaddedVBoxLayout(0),
			container.NewBorder(nil, nil, indicator, container.NewCenter(toggle), status), hint, failure)
	}
	hero := newThemedCard(panel, 16, 16, 10, summary)
	content.Add(hero)

	addresses := container.NewVBox()
	for _, ip := range []netip.Addr{r.Info.Member.IPv4, r.Info.Member.IPv6} {
		label := "IPv4"
		if ip.Is6() {
			label = "IPv6"
		}
		if len(addresses.Objects) != 0 {
			addresses.Add(widget.NewSeparator())
		}
		addr := ip.String()
		copyIP := c.newCopyButton("", func() string { return addr })
		addresses.Add(container.NewBorder(nil, nil, widget.NewLabel(label), copyIP, monoText(addr)))
	}
	content.Add(card(panel, addresses))

	forward := r.Profile.Mode == service.ModeForward
	routeName, settingName, settingValue := c.T("network.routes"), c.T("network.vpn"), c.T("dns.system")
	var bound []localapi.ForwardStatus
	var listeners *fyne.Container
	var listenersCard *themedCard
	if forward {
		routeName, settingName, settingValue = c.T("network.subnets"), c.T("network.forward"), c.T("count.rules", len(r.Profile.Forwards))
		listeners = container.NewVBox()
		listenersCard = card(panel, container.NewVBox(widget.NewLabelWithStyle(c.T("forward.bound"), fyne.TextAlignLeading, fyne.TextStyle{Bold: true}), listeners))
		listenersCard.Hide()
		content.Add(listenersCard)
	} else if n := len(r.DNS.Servers); n > 0 {
		settingValue = c.T("count.servers", n)
	}

	paths := widget.NewLabel("")
	routes := widget.NewLabel(c.T("count.subnets", len(r.Info.Routes)))
	valid := widget.NewLabel("")
	fw := widget.NewLabel(c.T("firewall.disabled"))
	if rules := r.Info.Firewall; rules != nil {
		fw.SetText(c.T("firewall.summary", len(rules.Inbound), len(rules.Outbound)))
	}
	scope := c.routeScope(r)
	list := container.New(layout.NewCustomPaddedVBoxLayout(0))
	for _, item := range []struct {
		name string
		icon fyne.Resource
		info *widget.Label
		open func()
	}{
		{settingName, theme.SettingsIcon(), widget.NewLabel(settingValue), func() { c.settings(r) }},
		{c.T("network.paths"), theme.ListIcon(), paths, func() { c.paths(r.ID) }},
		{routeName, theme.StorageIcon(), routes, func() {
			c.details(routeName, container.NewVBox(
				bodyText(fmt.Sprintf("%s  ·  MTU %d", scope, r.Info.MTU)),
				widget.NewSeparator(),
				c.routeListView(r),
			))
		}},
		{c.T("network.identity"), theme.AccountIcon(), valid, func() { c.identityDetails(r) }},
		{c.T("network.firewall"), theme.ConfirmIcon(), fw, func() { c.firewall(r) }},
	} {
		if len(list.Objects) > 0 {
			list.Add(widget.NewSeparator())
		}
		list.Add(newRow(item.name, item.icon, container.NewHBox(item.info, widget.NewIcon(theme.NavigateNextIcon())), false, item.open))
	}
	content.Add(card(panel, list))

	lookup := widget.NewButtonWithIcon(c.T("network.lookup"), theme.SearchIcon(), func() { c.lookup(r.ID) })
	diag := widget.NewButtonWithIcon(c.T("network.diagnostics"), theme.InfoIcon(), func() { c.diagnostics(r) })
	content.Add(container.NewGridWithColumns(2, lookup, diag))

	var summaryText, stats string
	refreshTime := func() {
		text := summaryText
		if c.activeID == r.ID && c.update.State == platform.Online && !c.update.Started.IsZero() {
			text += "  ·  " + formatDuration(time.Since(c.update.Started))
		}
		text += stats
		if text != hint.Text {
			hint.SetText(text)
		}
	}
	c.refreshTime = refreshTime
	expiry := minExpiry(r)
	c.subscribe(func() {
		remaining := time.Until(expiry)
		switch {
		case remaining <= 0:
			valid.Importance = widget.DangerImportance
			valid.SetText(c.T("label.expired"))
		case remaining <= 7*24*time.Hour:
			valid.Importance = widget.WarningImportance
			valid.SetText(c.T("count.days", int((remaining-1)/(24*time.Hour))+1))
		default:
			valid.Importance = widget.MediumImportance
			valid.SetText(expiry.Local().Format(time.DateOnly))
		}
		active := c.cancel != nil && c.activeID == r.ID
		state := platform.Idle
		var snapshot localapi.Snapshot
		switch {
		case active:
			state = cmp.Or(c.update.State, platform.Connecting)
			snapshot = c.update.Result.Snapshot
		case remaining <= 0:
			state = platform.Unauthorized
		case c.failure != nil && c.eventsID == r.ID:
			state = platform.Failed
		}

		if text := c.stateText(state); status.Text != text {
			status.SetText(text)
		}
		bg, icon := panel, theme.LoginIcon()
		switch state {
		case platform.Online:
			bg, icon = selected, theme.NewColoredResource(theme.ConfirmIcon(), theme.ColorNameSuccess)
		case platform.Permission, platform.Connecting, platform.Waiting, platform.Recovering, platform.Stopping:
			bg, icon = surfaceWarn, nil
		case platform.Failed, platform.Unauthorized:
			bg, icon = surfaceErr, theme.NewColoredResource(theme.WarningIcon(), theme.ColorNameError)
		}
		hero.SetBackground(bg)
		if icon == nil {
			stateIcon.Hide()
			spinner.Show()
			spinner.Start()
		} else {
			spinner.Stop()
			spinner.Hide()
			stateIcon.SetResource(icon)
			stateIcon.Show()
		}
		caption, importance := c.T("action.connect"), widget.HighImportance
		switch {
		case state == platform.Permission || state == platform.Connecting:
			caption, importance = c.T("action.cancel"), widget.MediumImportance
		case active:
			caption, importance = c.T("action.disconnect"), widget.MediumImportance
		case remaining <= 0:
			caption = c.T("action.replace")
		case c.cancel != nil:
			caption = c.T("action.switchNetwork")
		case state == platform.Failed:
			caption = c.T("action.retry")
		}
		if toggle.Text != caption || toggle.Importance != importance {
			toggle.Importance = importance
			toggle.SetText(caption)
		}
		if c.busy || c.update.State == platform.Stopping {
			toggle.Disable()
		} else {
			toggle.Enable()
		}

		summaryText, stats = scope, ""
		if forward && snapshot.Node.Started {
			summaryText = c.T("count.ports", len(snapshot.Forwards))
		}
		if state == platform.Online {
			stats = fmt.Sprintf("\n↑ %s  ·  ↓ %s", formatBytes(snapshot.Traffic.SentBytes), formatBytes(snapshot.Traffic.ReceivedBytes))
		}
		if forward {
			if !slices.Equal(bound, snapshot.Forwards) {
				bound = slices.Clone(snapshot.Forwards)
				c.listeners(listeners, bound)
				if len(bound) > 0 {
					listenersCard.Show()
				} else {
					listenersCard.Hide()
				}
			}
		} else {
			for _, exit := range snapshot.Exits {
				exitState := c.T("route.waiting")
				if exit.Established > 0 {
					exitState = c.T("route.established")
				} else if exit.Advertised > 0 {
					exitState = c.T("label.discovered")
				}
				stats += "\n" + exit.Prefix.String() + "  " + exitState
			}
		}
		refreshTime()

		switch {
		case state == platform.Failed:
			failure.SetText(c.Explain(c.failure))
			failure.Show()
		case remaining <= 0:
			failure.SetText(c.T("hint.expired"))
			failure.Show()
		case state == platform.Unauthorized:
			failure.SetText(c.T("hint.unauthorized"))
			failure.Show()
		default:
			failure.Hide()
		}
		if snapshot.Node.Started && state != platform.Stopping {
			lookup.Enable()
			paths.SetText(c.T("paths.summary", snapshot.DirectPaths, snapshot.RelayPaths))
		} else {
			lookup.Disable()
			paths.SetText(c.T("paths.none"))
		}
		if active || c.eventsID == r.ID {
			diag.Enable()
		} else {
			diag.Disable()
		}
	})
}

func formatDuration(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	s := int(d.Seconds())
	h := s / 3600
	m := (s % 3600) / 60
	sec := s % 60
	if h > 0 {
		return fmt.Sprintf("%d:%02d:%02d", h, m, sec)
	}
	return fmt.Sprintf("%02d:%02d", m, sec)
}

func formatBytes(b uint64) string {
	const (
		kib = 1024
		mib = 1024 * kib
		gib = 1024 * mib
	)
	switch {
	case b >= gib:
		return fmt.Sprintf("%.2f GiB", float64(b)/gib)
	case b >= mib:
		return fmt.Sprintf("%.1f MiB", float64(b)/mib)
	case b >= kib:
		return fmt.Sprintf("%.1f KiB", float64(b)/kib)
	default:
		return fmt.Sprintf("%d B", b)
	}
}

func (c *client) routeScope(r profile.Record) string {
	if r.Profile.Mode == service.ModeForward {
		return c.T("scope.forward")
	}
	var families []string
	for _, route := range r.Info.Imports {
		if route.Prefix.Bits() == 0 {
			if route.Prefix.Addr().Is4() {
				families = append(families, "IPv4")
			} else {
				families = append(families, "IPv6")
			}
		}
	}
	if len(families) == 0 {
		return c.T("scope.split")
	}
	return c.T("scope.default", strings.Join(families, " / "))
}
