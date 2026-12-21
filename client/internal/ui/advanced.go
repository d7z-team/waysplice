package ui

import (
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/client/internal/profile"
	"gopkg.d7z.net/waysplice/internal/protocol"
	"gopkg.d7z.net/waysplice/service"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/widget"
)

type numericUnit struct {
	name   string
	factor int64
}

var (
	durationUnits = []numericUnit{{"s", int64(time.Second)}, {"ms", int64(time.Millisecond)}, {"µs", int64(time.Microsecond)}, {"ns", 1}}
	rateUnits     = []numericUnit{{"MiB/s", 1 << 20}, {"KiB/s", 1 << 10}, {"B/s", 1}}
)

type numericField struct {
	key    string
	value  *formEntry
	unit   *widget.Select
	units  []numericUnit
	parsed int64
}

func (f *numericField) set(n int64) {
	for i, u := range f.units {
		if n%u.factor == 0 {
			f.unit.SetSelectedIndex(i)
			n /= u.factor
			break
		}
	}
	if n == 0 {
		f.value.SetText("")
	} else {
		f.value.SetText(strconv.FormatInt(n, 10))
	}
}

func (f *numericField) read() (int64, bool) {
	value := strings.TrimSpace(f.value.Text)
	if value == "" {
		return 0, true
	}
	n, err := strconv.ParseInt(value, 10, 64)
	if err != nil || n < 0 {
		return 0, false
	}
	if f.unit != nil {
		factor := f.units[f.unit.SelectedIndex()].factor
		if n > math.MaxInt64/factor {
			return 0, false
		}
		n *= factor
	}
	return n, true
}

func (c *client) advanced(rec profile.Record) {
	draft := rec
	body := container.NewVBox(bodyText(c.T("advanced.defaults")))
	e := c.edit(c.T("advanced.title"), body)
	changed := e.bindDraft(rec, &draft)
	var fields []*numericField
	number := func(section *fyne.Container, key, placeholder string, units []numericUnit) *numericField {
		f := &numericField{key: key, value: newFormEntry(), units: units}
		f.value.SetPlaceHolder(placeholder)
		section.Add(bodyText(c.T(key)))
		if len(units) > 0 {
			names := make([]string, len(units))
			for i, u := range units {
				names[i] = u.name
			}
			f.unit = widget.NewSelect(names, nil)
			section.Add(container.NewBorder(nil, nil, nil, f.unit, f.value))
		} else {
			section.Add(f.value)
		}
		fields = append(fields, f)
		return f
	}
	current, base := rec.Settings(), rec.Base.Settings(service.NodeOverrides{})
	bind := func(section *fyne.Container, key profile.Category, set func(*service.NodeSettings)) {
		set(&current)
		section.Add(e.restoreButton(&draft, key, func() { set(&base) }))
	}
	mtu := number(body, "advanced.mtu", strconv.Itoa(waysplice.DefaultMTU), nil)
	bind(body, profile.MTU, func(s *service.NodeSettings) { mtu.set(int64(s.MTU)) })

	timing := container.NewVBox()
	dial := number(timing, "advanced.timeout", c.T("label.auto"), durationUnits)
	interval := number(timing, "advanced.interval", c.T("label.auto"), durationUnits)
	threshold := number(timing, "advanced.threshold", "3", nil)
	bind(timing, profile.Timing, func(s *service.NodeSettings) {
		dial.set(int64(s.Timing.DialTimeout))
		interval.set(int64(s.Timing.Interval))
		threshold.set(int64(s.Timing.FailureThreshold))
	})

	limits := container.NewVBox()
	sessions := number(limits, "advanced.sessions", "2048", nil)
	circuits := number(limits, "advanced.circuits", strconv.Itoa(waysplice.DefaultMaxCircuits), nil)
	neighbor := number(limits, "advanced.neighbor", c.T("label.auto"), nil)
	rate := number(limits, "advanced.rate", c.T("advanced.unlimited"), rateUnits)
	bind(limits, profile.Limits, func(s *service.NodeSettings) {
		sessions.set(int64(s.Limits.MaxSessions))
		circuits.set(int64(s.Limits.MaxCircuits))
		neighbor.set(int64(s.Limits.CircuitsPerNeighbor))
		rate.set(int64(s.Limits.BytesPerSecond))
	})

	alpn := newFormEntry()
	alpn.SetPlaceHolder(protocol.DefaultALPN)
	groups := widget.NewCheckGroup(service.TLSGroups(), nil)
	tls := container.NewVBox(bodyText(c.T("advanced.tlsHint")), widget.NewLabel("ALPN"), alpn, bodyText(c.T("advanced.groups")), groups)
	bind(tls, profile.TLS, func(s *service.NodeSettings) {
		alpn.SetText(s.TLS.ALPN)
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
		problem = ""
		defer changed()
		for _, field := range fields {
			n, ok := field.read()
			if !ok || (field != dial && field != interval && n > math.MaxInt) {
				problem = c.T("advanced.invalid", c.T(field.key))
				return
			}
			field.parsed = n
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
		o.TLS = &service.TLSOptions{ALPN: alpn.Text, CurvePreferences: slices.Clone(groups.Selected)}
	}
	for _, field := range fields {
		field.value.OnChanged = update
		if field.unit != nil {
			field.unit.OnChanged = update
		}
	}
	alpn.OnChanged = update
	groups.OnChanged = func([]string) { update("") }
	e.submit.OnTapped = func() {
		if problem != "" {
			e.fail(problem)
			return
		}
		e.saveDraft(draft)
	}
}
