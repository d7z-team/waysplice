package ui

import (
	"slices"
	"strconv"
	"time"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/client/internal/profile"
	"gopkg.d7z.net/waysplice/internal/protocol"
	"gopkg.d7z.net/waysplice/service"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/widget"
)

func (c *client) advanced(rec profile.Record) {
	draft := rec
	body := container.NewVBox(bodyText(c.T("advanced.defaults")))
	e := c.edit(c.T("advanced.title"), body)
	changed := e.bindDraft(rec, &draft)
	current, base := rec.Settings(), rec.Base.Settings(service.NodeOverrides{})
	bind := func(section *fyne.Container, key profile.Category, set func(*service.NodeSettings)) {
		set(&current)
		section.Add(e.restoreButton(&draft, key, func() { set(&base) }))
	}
	mtu := c.number(body, "advanced.mtu", strconv.Itoa(waysplice.DefaultMTU), nil)
	bind(body, profile.MTU, func(s *service.NodeSettings) { mtu.set(int64(s.MTU)) })

	timing := container.NewVBox()
	dial := c.number(timing, "advanced.timeout", "", durationUnits)
	interval := c.number(timing, "advanced.interval", c.T("label.auto"), durationUnits)
	threshold := c.number(timing, "advanced.threshold", strconv.Itoa(waysplice.DefaultFailureThreshold), nil)
	bind(timing, profile.Timing, func(s *service.NodeSettings) {
		dial.set(int64(s.Timing.DialTimeout))
		interval.set(int64(s.Timing.Interval))
		threshold.set(int64(s.Timing.FailureThreshold))
	})

	limits := container.NewVBox()
	sessions := c.number(limits, "advanced.sessions", strconv.Itoa(waysplice.DefaultMaxSessions), nil)
	circuits := c.number(limits, "advanced.circuits", strconv.Itoa(waysplice.DefaultMaxCircuits), nil)
	neighbor := c.number(limits, "advanced.neighbor", strconv.Itoa(current.Limits.DefaultPerNeighbor()), nil)
	rateUnits := []numericUnit{{"MiB/s", 1 << 20}, {"KiB/s", 1 << 10}, {"B/s", 1}}
	rate := c.number(limits, "advanced.rate", c.T("advanced.unlimited"), rateUnits)
	bind(limits, profile.Limits, func(s *service.NodeSettings) {
		sessions.set(int64(s.Limits.MaxSessions))
		circuits.set(int64(s.Limits.MaxCircuits))
		neighbor.set(int64(s.Limits.CircuitsPerNeighbor))
		rate.set(int64(s.Limits.BytesPerSecond))
	})

	alpn := c.valueField(protocol.DefaultALPN, nil, nil)
	alpn.ordered = true
	groups := widget.NewCheckGroup(service.TLSGroups(), nil)
	tls := container.NewVBox(bodyText(c.T("advanced.tlsHint")), widget.NewLabel("ALPN"), alpn.Container, bodyText(c.T("advanced.groups")), groups)
	bind(tls, profile.TLS, func(s *service.NodeSettings) {
		alpn.reset(s.TLS.ALPN)
		groups.SetSelected(slices.Clone(s.TLS.CurvePreferences))
	})
	body.Add(widget.NewAccordion(
		widget.NewAccordionItem(c.T("advanced.timing"), timing),
		widget.NewAccordionItem(c.T("advanced.limits"), limits),
		widget.NewAccordionItem(c.T("advanced.tls"), tls),
	))
	var problem string
	e.dirty = func() bool { return problem != "" || rec.Edited(draft) }
	update := func(string) {
		defer changed()
		problem = c.readNumbers(mtu, dial, interval, threshold, sessions, circuits, neighbor, rate)
		if problem != "" {
			return
		}
		if mtu.parsed != 0 && (mtu.parsed < waysplice.MinMTU || mtu.parsed > waysplice.MaxIPPacketSize) {
			problem = c.T("advanced.mtuRange")
			return
		}
		o := &draft.Profile.Overrides
		o.MTU = new(uint32(mtu.parsed))
		o.Timing = &service.Timing{DialTimeout: time.Duration(dial.parsed), Interval: time.Duration(interval.parsed), FailureThreshold: int(threshold.parsed)}
		o.Limits = &service.Capacity{
			MaxSessions: int(sessions.parsed), MaxCircuits: int(circuits.parsed),
			CircuitsPerNeighbor: int(neighbor.parsed), BytesPerSecond: int(rate.parsed),
		}
		neighbor.value.SetPlaceHolder(strconv.Itoa(o.Limits.DefaultPerNeighbor()))
		o.TLS = &service.TLSOptions{ALPN: alpn.values(), CurvePreferences: slices.Clone(groups.Selected)}
	}
	dial.bindDuration(waysplice.DefaultDialTimeout, update)
	interval.bindDuration(0, update)
	for _, field := range []*numericField{mtu, threshold, sessions, circuits, neighbor, rate} {
		field.value.OnChanged = update
	}
	rate.unit.OnChanged = update
	alpn.changed = func() { update("") }
	groups.OnChanged = func([]string) { update("") }
	e.submit.OnTapped = func() {
		if problem != "" {
			e.fail(problem)
			return
		}
		e.saveDraft(draft)
	}
}
