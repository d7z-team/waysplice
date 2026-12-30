package ui

import (
	"errors"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/client/internal/workspace"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/driver/mobile"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
)

// Fyne routes key events to a focused entry before the canvas.
type formEntry struct{ widget.Entry }

func newFormEntry() *formEntry {
	e := &formEntry{}
	e.Wrapping = fyne.TextWrap(fyne.TextTruncateClip)
	e.ExtendBaseWidget(e)
	return e
}

func secretField(label string) *formEntry {
	entry := newFormEntry()
	entry.Password = true
	entry.SetPlaceHolder(label)
	return entry
}

func entryWithText(text string) *formEntry {
	e := newFormEntry()
	e.SetText(text)
	return e
}

func (e *formEntry) TypedKey(key *fyne.KeyEvent) {
	if key.Name == fyne.KeyEscape || key.Name == mobile.KeyBack {
		if cv := fyne.CurrentApp().Driver().CanvasForObject(e); cv != nil && cv.OnTypedKey() != nil {
			cv.OnTypedKey()(key)
		}
		return
	}
	e.Entry.TypedKey(key)
}

func (c *client) validateDisplayName(name *formEntry, submit *widget.Button, previous string) {
	name.Validator = func(value string) error {
		if !workspace.ValidDisplayName(strings.TrimSpace(value)) {
			return errors.New(c.T("error.name"))
		}
		return nil
	}
	name.OnChanged = func(value string) {
		if strings.TrimSpace(value) == previous || name.Validator(value) != nil {
			submit.Disable()
		} else {
			submit.Enable()
		}
	}
	name.OnChanged(name.Text)
}

type numericUnit struct {
	name   string
	factor int64
}

var durationUnits = []numericUnit{{"s", int64(time.Second)}, {"ms", int64(time.Millisecond)}, {"µs", int64(time.Microsecond)}, {"ns", 1}}

type numericField struct {
	key    string
	value  *formEntry
	unit   *widget.Select
	units  []numericUnit
	limit  int64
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

func (c *client) readNumbers(fields ...*numericField) string {
	for _, f := range fields {
		value := strings.TrimSpace(f.value.Text)
		if value == "" {
			f.parsed = 0
			continue
		}
		factor := int64(1)
		if f.unit != nil {
			factor = f.units[f.unit.SelectedIndex()].factor
		}
		n, err := strconv.ParseInt(value, 10, 64)
		if err != nil || n < 0 || n > f.limit/factor {
			return c.T("advanced.invalid", c.T(f.key))
		}
		f.parsed = n * factor
	}
	return ""
}

func (c *client) number(section *fyne.Container, key, placeholder string, units []numericUnit) *numericField {
	f := &numericField{key: key, value: newFormEntry(), units: units, limit: math.MaxInt}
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
	return f
}

func (f *numericField) bindDuration(fallback time.Duration, change func(string)) {
	f.limit = math.MaxInt64
	refresh := func() {
		if fallback == 0 {
			return
		}
		divisor := f.units[f.unit.SelectedIndex()].factor
		f.value.SetPlaceHolder(strconv.FormatInt(int64(fallback)/divisor, 10))
	}
	refresh()
	f.value.OnChanged = change
	f.unit.OnChanged = func(value string) {
		refresh()
		change(value)
	}
}

type valueList struct {
	*fyne.Container
	items       []string
	pending     *formEntry
	placeholder string
	ordered     bool
	keepCommas  bool
	changed     func()
	normalize   func(string) (string, error)
	c           *client
}

func (l *valueList) values() []string {
	if l.normalize == nil {
		values := slices.Clone(l.items)
		if l.pending.Text != "" {
			values = append(values, l.pending.Text)
		}
		return values
	}
	var values []string
	seen := map[string]bool{}
	for _, text := range slices.Concat(l.items, []string{l.pending.Text}) {
		fields := strings.FieldsFunc(text, func(r rune) bool { return unicode.IsSpace(r) || !l.keepCommas && (r == ',' || r == '，') })
		for _, s := range fields {
			if v, err := l.normalize(s); err == nil {
				s = v
			}
			if !seen[s] {
				values = append(values, s)
				seen[s] = true
			}
		}
	}
	return values
}

func (l *valueList) reset(values []string) {
	l.items = slices.Clone(values)
	l.pending = newFormEntry()
	l.pending.SetPlaceHolder(l.placeholder)
	l.pending.OnChanged = func(string) { l.changed() }
	l.renderRows()
}

func (l *valueList) renderRows() {
	rows := make([]fyne.CanvasObject, 0, len(l.items)+1)
	move := func(i, j int) {
		l.items[i], l.items[j] = l.items[j], l.items[i]
		l.renderRows()
		l.changed()
	}
	for i, value := range l.items {
		remove := action("", theme.DeleteIcon(), func() {
			l.items = slices.Delete(l.items, i, i+1)
			l.renderRows()
			l.changed()
		})
		var buttons fyne.CanvasObject = remove
		var content fyne.CanvasObject
		var warning *widget.Label
		if l.ordered {
			label := widget.NewLabel(value)
			label.Wrapping = fyne.TextWrapBreak
			label.Selectable = true
			content = centerY(label)
			if len(l.items) > 1 {
				up, down := layout.NewSpacer(), layout.NewSpacer()
				if i > 0 {
					up = action("", theme.MoveUpIcon(), func() { move(i, i-1) })
				}
				if i+1 < len(l.items) {
					down = action("", theme.MoveDownIcon(), func() { move(i, i+1) })
				}
				buttons = container.NewGridWithColumns(3, up, down, remove)
			}
		} else {
			field := newFormEntry()
			field.SetPlaceHolder(l.placeholder)
			field.SetText(value)
			field.OnChanged = func(text string) {
				l.items[i] = text
				if warning != nil {
					warning.Hide()
				}
				l.changed()
			}
			content = field
		}
		rows = append(rows, container.NewBorder(nil, nil, nil, centerY(buttons), content))
		if l.normalize == nil {
			continue
		}
		if _, err := l.normalize(value); err != nil {
			warning = bodyText(l.c.Explain(err))
			warning.Importance = widget.DangerImportance
			rows = append(rows, warning)
		}
	}
	add := func() {
		l.reset(l.values())
		l.changed()
		l.c.window.Canvas().Focus(l.pending)
	}
	l.pending.OnSubmitted = func(string) { add() }
	rows = append(rows, container.NewBorder(nil, nil, nil, action("", theme.ContentAddIcon(), add), l.pending))
	l.Objects = rows
	l.Refresh()
}

type addressInput struct {
	ip, port *formEntry
}

func newAddressInput() *addressInput {
	f := &addressInput{ip: newFormEntry(), port: newFormEntry()}
	f.ip.SetPlaceHolder("IPv4 / IPv6")
	f.port.SetPlaceHolder("1 – 65535")
	return f
}

func (f *addressInput) splitAddress(text string) (uint16, bool) {
	ap, err := netip.ParseAddrPort(strings.TrimSpace(text))
	if err != nil {
		return 0, false
	}
	f.ip.SetText(ap.Addr().String())
	if ap.Port() != 0 {
		f.port.SetText(strconv.Itoa(int(ap.Port())))
	} else {
		f.port.SetText("")
	}
	return ap.Port(), true
}

func parseIP(raw string) (netip.Addr, bool) {
	ip, err := netip.ParseAddr(strings.TrimSpace(raw))
	return ip, err == nil && ip.Zone() == "" && !ip.Is4In6()
}

func portNumber(raw string) (uint16, bool) {
	n, err := strconv.ParseUint(strings.TrimSpace(raw), 10, 16)
	return uint16(n), err == nil && n > 0
}

func (f *addressInput) address() (netip.AddrPort, bool) {
	ip, err := netip.ParseAddr(strings.TrimSpace(f.ip.Text))
	p, ok := portNumber(f.port.Text)
	return netip.AddrPortFrom(ip, p), err == nil && ok
}

type prefixInput struct {
	row      *fyne.Container
	ip, bits *formEntry
}

func (c *client) prefixField(value string) prefixInput {
	ip, bits := newFormEntry(), newFormEntry()
	ip.SetPlaceHolder("IPv4 / IPv6")
	bits.SetPlaceHolder(c.T("route.bits"))
	ip.OnChanged = func(s string) {
		if prefix, err := netip.ParsePrefix(strings.TrimSpace(s)); err == nil {
			ip.SetText(prefix.Addr().String())
			bits.SetText(strconv.Itoa(prefix.Bits()))
		}
	}
	ip.SetText(value)
	return prefixInput{container.NewGridWithColumns(2, ip, bits), ip, bits}
}

func (f prefixInput) read(c *client, warnings *[]string) (netip.Prefix, bool) {
	raw := strings.TrimSpace(f.ip.Text)
	bits := strings.TrimSpace(f.bits.Text)
	if raw == "" && bits == "" {
		return netip.Prefix{}, true
	}
	addr, ok := parseIP(raw)
	if !ok {
		return netip.Prefix{}, false
	}
	n := addr.BitLen()
	if bits != "" {
		var err error
		n, err = strconv.Atoi(bits)
		if err != nil || n < 0 || n > addr.BitLen() {
			return netip.Prefix{}, false
		}
	}
	p := netip.PrefixFrom(addr, n)
	if p != p.Masked() {
		*warnings = append(*warnings, c.T("route.mask", p.Masked().String()))
	}
	return p.Masked(), true
}

func (c *client) knownPeers(id string) []waysplice.PathStatus {
	if id == "" || c.activeID != id {
		return nil
	}
	var peers []waysplice.PathStatus
	now := time.Now()
	seen := map[waysplice.PeerID]bool{}
	for _, p := range c.update.Result.Paths {
		if !seen[p.Peer] && now.Before(p.AuthorizedUntil) {
			seen[p.Peer] = true
			peers = append(peers, p)
		}
	}
	return peers
}

func peerIDText(id waysplice.PeerID) string {
	if id == (waysplice.PeerID{}) {
		return ""
	}
	return id.String()
}

func remotePeerID(value string, local waysplice.PeerID) (waysplice.PeerID, bool) {
	var id waysplice.PeerID
	err := id.UnmarshalText([]byte(strings.TrimSpace(value)))
	return id, err == nil && id != (waysplice.PeerID{}) && id != local
}

func (c *client) peerChoices(id string, target *formEntry, byKey bool) *widget.Select {
	keys := make(map[string]string)
	var choices []string
	for _, p := range c.knownPeers(id) {
		label := p.Addresses.IPv4.String()
		if byKey {
			label += "  ·  " + p.Addresses.IPv6.String()
			choices = append(choices, label)
			keys[label] = p.Peer.String()
		} else {
			choices = append(choices, label, p.Addresses.IPv6.String())
		}
	}
	pick := widget.NewSelect(choices, target.SetText)
	if byKey {
		pick.OnChanged = func(label string) {
			if id, ok := keys[label]; ok {
				target.SetText(id)
				pick.ClearSelected()
			}
		}
	}
	pick.PlaceHolder = c.T("firewall.peer")
	if len(choices) == 0 {
		pick.Hide()
	}
	return pick
}

func (c *client) valueField(hint string, initial []string, normalize func(string) (string, error)) *valueList {
	l := &valueList{Container: container.NewVBox(), c: c, placeholder: hint, normalize: normalize, changed: func() {}}
	l.reset(initial)
	return l
}

func normalizeIP(raw string) (string, error) {
	ip, err := netip.ParseAddr(raw)
	return ip.String(), err
}

func normalizePrefix(raw string) (string, error) {
	p, err := netip.ParsePrefix(raw)
	if err == nil && p != p.Masked() {
		return "", fmt.Errorf("expected %s", p.Masked())
	}
	return p.String(), err
}

func parseValues[T any](list *valueList, parse func(string) (T, error)) ([]T, error) {
	var result []T
	for _, text := range list.values() {
		value, err := parse(text)
		if err != nil {
			return nil, err
		}
		result = append(result, value)
	}
	return result, nil
}
