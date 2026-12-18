package ui

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"gopkg.d7z.net/waysplice"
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
	content.Add(c.statusCard(r))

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
		addresses.Add(container.NewBorder(nil, nil, nil, container.NewCenter(copyIP), centerY(container.New(&pairLayout{}, widget.NewLabel(label), monoText(addr)))))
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
		listenersCard = card(panel, listeners)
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
	list := container.New(layout.NewCustomPaddedVBoxLayout(0))
	for _, item := range []struct {
		name string
		icon fyne.Resource
		info *widget.Label
		open func()
	}{
		{settingName, theme.SettingsIcon(), widget.NewLabel(settingValue), func() { c.connectionSettings(r) }},
		{c.T("network.paths"), theme.ListIcon(), paths, func() { c.paths(r.ID) }},
		{routeName, theme.StorageIcon(), routes, func() { c.routes(r, routeName) }},
		{c.T("network.identity"), theme.AccountIcon(), valid, func() { c.identityDetails(r) }},
		{c.T("network.firewall"), theme.ConfirmIcon(), fw, func() { c.firewall(r) }},
	} {
		if len(list.Objects) > 0 {
			list.Add(widget.NewSeparator())
		}
		list.Add(newRowButton(item.name, item.icon, item.open).withLabel(item.info))
	}
	content.Add(card(panel, list))

	lookup := widget.NewButtonWithIcon(c.T("network.lookup"), theme.SearchIcon(), func() { c.lookup(r.ID, netip.Addr{}) })
	diag := widget.NewButtonWithIcon(c.T("network.diagnostics"), theme.InfoIcon(), func() { c.diagnostics(r) })
	content.Add(container.New(&actionLayout{equal: true}, lookup, diag))

	expiry := minExpiry(r)
	c.subscribe(func() {
		remaining := time.Until(expiry)
		switch {
		case remaining <= 0:
			valid.Importance = widget.DangerImportance
			setLabelText(valid, c.T("label.expired"))
		case remaining <= 7*24*time.Hour:
			valid.Importance = widget.WarningImportance
			setLabelText(valid, c.T("count.days", int((remaining-1)/(24*time.Hour))+1))
		default:
			valid.Importance = widget.MediumImportance
			setLabelText(valid, expiry.Local().Format(time.DateOnly))
		}
		active := c.cancel != nil && c.activeID == r.ID
		var snapshot localapi.Snapshot
		if active {
			snapshot = c.update.Result.Snapshot
		}
		if forward && !slices.Equal(bound, snapshot.Forwards) {
			bound = snapshot.Forwards
			listeners.RemoveAll()
			if len(bound) == 0 {
				listenersCard.Hide()
			} else {
				listeners.Add(c.forwardListeners(bound))
				listenersCard.Show()
			}
		}
		if snapshot.Node.Started && c.update.State != platform.Stopping {
			lookup.Enable()
			setLabelText(paths, c.T("paths.summary", snapshot.DirectPaths, snapshot.RelayPaths))
		} else {
			lookup.Disable()
			setLabelText(paths, c.T("paths.none"))
		}
		if active || c.history.networkID == r.ID {
			diag.Enable()
		} else {
			diag.Disable()
		}
	})
}

func (c *client) networkState(id string, expiry time.Time) (platform.State, bool) {
	expired := !time.Now().Before(expiry)
	switch {
	case c.cancel != nil && c.activeID == id:
		return cmp.Or(c.update.State, platform.Connecting), expired
	case expired:
		return platform.Unauthorized, true
	case c.history.failure != nil && c.history.networkID == id:
		return platform.Failed, false
	default:
		return platform.Idle, false
	}
}

func (c *client) statusCard(r profile.Record) *connectionCard {
	expiry := minExpiry(r)
	status := heading("")
	hint := widget.NewLabel("")
	status.Truncation, hint.Truncation = fyne.TextTruncateEllipsis, fyne.TextTruncateEllipsis
	action := widget.NewLabelWithStyle("", fyne.TextAlignTrailing, fyne.TextStyle{Bold: true})
	hero := &connectionCard{status: status, action: action}
	hero.ExtendBaseWidget(hero)
	hero.activate = func() {
		switch {
		case c.cancel != nil && c.activeID == r.ID:
			c.stop(nil)
		case !time.Now().Before(expiry):
			c.importFile(&r, false)
		default:
			c.connectRecord(r)
		}
	}
	spinner := widget.NewActivity()
	stateIcon := widget.NewIcon(theme.LoginIcon())
	base := c.app.Settings().Theme()
	activity := container.NewThemeOverride(spinner, actionTheme{Theme: base, foreground: theme.ColorNamePrimary})
	indicator := container.NewCenter(container.NewStack(stateIcon, activity))
	lines := container.New(layout.NewCustomPaddedVBoxLayout(0), status, hint)
	row := container.NewBorder(nil, nil, indicator, centerY(action), lines)
	hero.body = pad(16, 10, container.NewThemeOverride(row, compactTextTheme{base}))
	refreshHint := func(state platform.State, expired bool) {
		text := c.statusHint(r, state, expired)
		importance := widget.MediumImportance
		if state == platform.Failed || state == platform.Unauthorized {
			importance = widget.DangerImportance
		}
		if hint.Text != text || hint.Importance != importance {
			hint.Importance = importance
			hint.SetText(text)
		}
	}
	c.refreshTime = func() {
		if c.activeID == r.ID && c.update.State == platform.Online {
			refreshHint(platform.Online, false)
		}
	}
	var previous platform.State
	c.subscribe(func() {
		state, expired := c.networkState(r.ID, expiry)
		active := c.cancel != nil && c.activeID == r.ID
		if state != previous {
			previous = state
			status.SetText(c.stateText(state))
			icon := theme.LoginIcon()
			switch state {
			case platform.Online:
				icon = theme.NewColoredResource(theme.ConfirmIcon(), theme.ColorNamePrimary)
			case platform.Permission, platform.Connecting, platform.Waiting, platform.Recovering, platform.Stopping:
				icon = nil
			case platform.Failed, platform.Unauthorized:
				icon = theme.NewColoredResource(theme.WarningIcon(), theme.ColorNameError)
			}
			if icon == nil {
				stateIcon.Hide()
				activity.Show()
			} else {
				spinner.Stop()
				activity.Hide()
				stateIcon.SetResource(icon)
				stateIcon.Show()
			}
		}
		if activity.Visible() {
			// Fyne stops the animation when a hidden page loses its renderer.
			spinner.Start()
		}
		refreshHint(state, expired)
		caption := c.T("action.connect")
		switch {
		case state == platform.Permission || state == platform.Connecting:
			caption = c.T("action.cancel")
		case active:
			caption = c.T("action.disconnect")
		case expired:
			caption = c.T("action.replace")
		case c.cancel != nil:
			caption = c.T("action.switchNetwork")
		case state == platform.Failed:
			caption = c.T("action.retry")
		}
		importance := widget.HighImportance
		if c.busy || c.update.State == platform.Stopping {
			importance = widget.LowImportance
			hero.Disable()
		} else {
			hero.Enable()
		}
		if action.Text != caption || action.Importance != importance {
			action.Importance = importance
			action.SetText(caption)
		}
	})
	return hero
}

func (c *client) statusHint(r profile.Record, state platform.State, expired bool) string {
	switch state {
	case platform.Online:
		mode := "VPN"
		if r.Profile.Mode == service.ModeForward {
			mode = c.T("network.forwardBadge")
		}
		if c.update.Started.IsZero() {
			return mode
		}
		seconds := max(0, int(time.Since(c.update.Started)/time.Second))
		return fmt.Sprintf("%s · %02d:%02d:%02d", mode, seconds/3600, seconds/60%60, seconds%60)
	case platform.Permission:
		return c.T("hint.permission")
	case platform.Waiting, platform.Recovering:
		switch {
		case c.vpnAffectsTraffic(r):
			return c.T("hint.vpn")
		case state == platform.Recovering:
			return c.T("hint.recovering")
		case len(r.Info.Entrypoints) == 0:
			if r.Info.Listen != nil && len(r.Info.Listen) == 0 {
				return c.T("hint.addEntry")
			}
			return c.T("identity.passive")
		case r.Profile.Mode == service.ModeForward && len(c.update.Result.Snapshot.Forwards) > 0:
			return c.T("forward.waiting")
		default:
			return c.T("paths.check")
		}
	case platform.Failed:
		return cmp.Or(c.failureSummary(c.history.failure), c.T("diagnostics.open"))
	case platform.Unauthorized:
		if expired {
			return c.T("hint.expired")
		}
		return c.T("hint.unauthorized")
	default:
		return c.routeScope(r)
	}
}

func (c *client) vpnAffectsTraffic(r profile.Record) bool {
	return r.Profile.Mode == service.ModeVPN && c.update.Result.Snapshot.Node.Started &&
		(len(r.DNS.Servers) > 0 || slices.ContainsFunc(r.Info.Imports, func(route waysplice.ImportedRoute) bool {
			return route.Prefix.Bits() == 0
		}))
}

func (c *client) routeScope(r profile.Record) string {
	if r.Profile.Mode == service.ModeForward {
		return c.T("scope.forward")
	}
	var families []string
	for _, route := range r.Imports() {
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
