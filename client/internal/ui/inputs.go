package ui

import (
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"gopkg.d7z.net/waysplice"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/driver/mobile"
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

func (e *formEntry) TypedKey(key *fyne.KeyEvent) {
	if key.Name == fyne.KeyEscape || key.Name == mobile.KeyBack {
		if cv := fyne.CurrentApp().Driver().CanvasForObject(e); cv != nil && cv.OnTypedKey() != nil {
			cv.OnTypedKey()(key)
		}
		return
	}
	e.Entry.TypedKey(key)
}

type valueList struct {
	*fyne.Container
	entries     []*formEntry
	placeholder string
	ordered     bool
	changed     func()
	normalize   func(string) (string, error)
	c           *client
}

func (l *valueList) values() []string {
	var values []string
	seen := map[string]bool{}
	for _, e := range l.entries {
		fields := strings.FieldsFunc(e.Text, func(r rune) bool { return r == ',' || r == '，' || unicode.IsSpace(r) })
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
	l.RemoveAll()
	l.entries = nil
	for i := range len(values) + 1 {
		var s string
		if i < len(values) {
			s = values[i]
		}
		field := newFormEntry()
		field.SetPlaceHolder(l.placeholder)
		field.SetText(s)
		var warning *widget.Label
		field.OnChanged = func(string) {
			if warning != nil {
				warning.Hide()
			}
			l.changed()
		}
		buttons := container.NewHBox()
		if i == len(values) {
			add := func() {
				l.reset(l.values())
				l.changed()
				l.c.window.Canvas().Focus(l.entries[len(l.entries)-1])
			}
			field.OnSubmitted = func(string) { add() }
			buttons.Add(action("", theme.ContentAddIcon(), add))
		} else {
			if l.ordered && i > 0 {
				buttons.Add(action("", theme.MoveUpIcon(), func() {
					a, b := l.entries[i-1], l.entries[i]
					prev := a.Text
					a.SetText(b.Text)
					b.SetText(prev)
				}))
			}
			buttons.Add(action("", theme.DeleteIcon(), func() {
				l.entries = slices.Delete(l.entries, i, i+1)
				l.reset(l.values())
				l.changed()
			}))
		}
		l.entries = append(l.entries, field)
		row := container.NewBorder(nil, nil, nil, buttons, field)
		l.Add(row)
		if s != "" {
			if _, err := l.normalize(s); err != nil {
				warning = bodyText(l.c.Explain(err))
				warning.Importance = widget.DangerImportance
				l.Add(warning)
			}
		}
	}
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
	if c.activeID != id {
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
		pick.OnChanged = func(label string) { target.SetText(keys[label]) }
	}
	pick.PlaceHolder = c.T("firewall.peer")
	if len(choices) == 0 {
		pick.Hide()
	}
	return pick
}
