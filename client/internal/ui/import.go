package ui

import (
	"cmp"
	"context"
	"errors"
	"io"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"gopkg.d7z.net/waysplice/client/internal/platform"
	"gopkg.d7z.net/waysplice/client/internal/profile"
	"gopkg.d7z.net/waysplice/firewall"
	"gopkg.d7z.net/waysplice/service"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/storage"
	"fyne.io/fyne/v2/widget"
)

// Read and validate off the UI thread. Only the page that opened the picker
// may consume its result.
func openFile[T any](c *client, title string, ext []string, read func(io.Reader) (T, error), use func(T) error) {
	if c.busy || c.update.State == platform.Stopping {
		return
	}
	page := c.page
	picker := dialog.NewFileOpen(func(reader fyne.URIReadCloser, err error) {
		if err != nil {
			c.details(c.T("import.openFailed"), bodyText(c.Explain(err)))
			return
		}
		if reader == nil {
			return
		}
		c.setBusy(true)
		go func() {
			value, err := read(reader)
			err = errors.Join(err, reader.Close())
			fyne.Do(func() {
				c.setBusy(false)
				if c.page != page {
					return
				}
				if err == nil {
					err = use(value)
				}
				if err != nil {
					c.details(c.T("import.failed"), bodyText(c.Explain(err)))
				}
			})
		}()
	}, c.window)
	// Android document providers may not assign a MIME type to .waysplice files.
	if !c.mobile && len(ext) > 0 {
		picker.SetFilter(storage.NewExtensionFileFilter(ext))
	}
	picker.SetTitleText(title)
	picker.SetConfirmText(c.T("action.open"))
	picker.SetDismissText(c.T("action.cancel"))
	c.showFileDialog(picker)
}

func (c *client) importFile(previous *profile.Record, update bool) {
	ext := []string{".waysplice", ".zip"}
	if update {
		ext = append(ext, ".yml", ".yaml")
	}
	openFile(c, c.T("network.import"), ext, func(reader io.Reader) (profile.Record, error) {
		if update {
			return previous.Update(context.Background(), reader)
		}
		return profile.Import(context.Background(), reader, previous)
	}, func(rec profile.Record) error {
		c.confirmImport(rec, previous, update)
		return nil
	})
}

func (c *client) confirmImport(rec profile.Record, previous *profile.Record, updating bool) {
	for _, existing := range c.records {
		if existing.ID == rec.ID || len(existing.CSR) != 0 || existing.Info.Cluster != rec.Info.Cluster || existing.Info.Member.ID != rec.Info.Member.ID {
			continue
		}
		d := c.newDialog(c.T("network.import"), c.T("action.view"), bodyText(c.T("import.duplicate", existing.Name)))
		d.submit.OnTapped = func() { d.close(); c.selectNetwork(existing.ID); c.identityDetails(existing) }
		d.show()
		return
	}
	if previous != nil && len(previous.CSR) == 0 {
		c.reviewUpdate(*previous, rec, updating)
		return
	}
	name := newFormEntry()
	name.SetText(rec.Name)
	body := container.NewVBox(widget.NewLabel(c.T("import.name")), name,
		c.fingerprint(c.T("identity.root"), rec.Info.Root), c.deploymentSummary(rec))
	e := c.edit(c.T("import.check"), body)
	e.submit.SetText(c.T("import.confirm"))
	c.validateNetworkName(name, e.submit, "")
	e.watch(name)
	e.submit.OnTapped = func() {
		if e.beginSave() {
			rec.Name = strings.TrimSpace(name.Text)
			c.applyAndSave(rec)
		}
	}
}

func (c *client) reviewUpdate(previous, rec profile.Record, updating bool) {
	title := c.T("import.replace")
	if updating {
		title = c.T("action.update")
	}
	body := container.NewVBox(heading(rec.Name))
	e := c.edit(title, body)
	draft := rec
	changed := e.bindDraft(previous, &draft)
	choices := make(map[profile.Category]*widget.Select)
	preview := container.NewVBox()
	summary := container.NewVBox()
	sections := widget.NewAccordion(
		widget.NewAccordionItem(c.T("import.effective"), summary),
		widget.NewAccordionItem(c.T("import.current"), c.deploymentSummary(previous)),
	)
	keys := previous.Info.StartupChanges(rec.Info)
	var warnings []string
	refresh := func() {
		draft.Profile = rec.Profile
		for category, choice := range choices {
			if choice.SelectedIndex() == 1 {
				draft.Restore(category)
			}
		}
		warnings = append(c.filterWarnings(previous.Filter(), draft.Filter()), c.defaultWarnings(previous, draft)...)
		preview.Objects = c.deploymentChanges(previous, draft, keys, warnings).Objects
		preview.Refresh()
		summary.Objects = c.deploymentSummary(draft).Objects
		if len(keys) > 0 {
			summary.Objects = append(summary.Objects, monoText(strings.Join(keys, " · ")))
		}
		summary.Refresh()
		changed()
	}
	if updating {
		imported := rec.Imported()
		overrides := rec.Differences(imported)
		incoming := previous.Imported().Differences(imported)
		optional, conflicts := container.NewVBox(), container.NewVBox()
		for _, category := range overrides {
			choice := widget.NewSelect([]string{c.T("settings.local"), c.T("settings.inherited")}, nil)
			section := optional
			if slices.Contains(incoming, category) {
				section = conflicts
				choice.PlaceHolder = c.T("import.choose")
			} else {
				choice.SetSelectedIndex(0)
			}
			choices[category] = choice
			choice.OnChanged = func(string) { refresh() }
			section.Add(widget.NewLabel(c.T(string(category))))
			section.Add(choice)
		}
		if len(conflicts.Objects) > 0 {
			body.Add(bodyText(c.T("import.conflicts")))
			body.Add(conflicts)
		}
		if len(optional.Objects) > 0 {
			body.Add(widget.NewAccordion(widget.NewAccordionItem(c.T("settings.local"), optional)))
		}
		if len(overrides) > 0 {
			sections.Append(widget.NewAccordionItem(c.T("settings.inherited"), c.deploymentSummary(imported)))
		}
	}
	body.Add(preview)
	body.Add(sections)
	refresh()
	var validateDNS func() error
	var dnsOptions *widget.Accordion
	if updating && len(rec.DNS.Servers) > 0 {
		dns, validate := c.dnsFields(&draft, draft.InterfaceRoutes, changed)
		validateDNS = validate
		dnsOptions = widget.NewAccordion(widget.NewAccordionItem(c.T("network.vpn"), dns))
		body.Add(dnsOptions)
	}
	e.submit.OnTapped = func() {
		for _, choice := range choices {
			if choice.SelectedIndex() < 0 {
				e.fail(c.T("import.choose"))
				return
			}
		}
		if validateDNS != nil {
			if err := validateDNS(); err != nil {
				dnsOptions.Open(0)
				e.scroll.ScrollToBottom()
				e.fail(c.Explain(err))
				return
			}
		}
		e.checkWarnings(warnings, func() {
			// Import has checked the complete deployment. Only updates can
			// combine a new baseline with local choices after that check.
			if updating {
				e.saveDraft(draft)
			} else if e.beginSave() {
				c.applyAndSave(draft)
			}
		})
	}
}

func (c *client) deploymentChanges(old, next profile.Record, startup, warnings []string) *fyne.Container {
	box := container.NewVBox()
	var fields []string
	for _, category := range old.Differences(next) {
		fields = append(fields, c.T(string(category)))
	}
	if len(startup) > 0 {
		fields = append(fields, c.T("import.startup"))
	}
	if len(fields) > 0 {
		box.Add(bodyText(c.T("import.changed", strings.Join(fields, " · "))))
	}
	a, b := old.Info, next.Info
	diff := func(key, before, after string) {
		if before != after {
			box.Add(kvRow(c.T(key), bodyText(cmp.Or(before, c.T("label.none"))+" → "+cmp.Or(after, c.T("label.none")))))
		}
	}
	diff("identity.nodeExpiry", a.NodeExpires.Local().Format(time.DateTime), b.NodeExpires.Local().Format(time.DateTime))
	diff("identity.grantExpiry", a.GrantExpires.Local().Format(time.DateTime), b.GrantExpires.Local().Format(time.DateTime))
	diff("identity.groups", strings.Join(a.Member.Groups, " · "), strings.Join(b.Member.Groups, " · "))
	if slices.ContainsFunc(b.Member.Groups, func(group string) bool { return !slices.Contains(a.Member.Groups, group) }) {
		box.Add(bodyText(c.T("import.groups")))
	}
	diff("identity.allowedVIP", addressLines(a.Member.AnycastIPs), addressLines(b.Member.AnycastIPs))
	diff("identity.prefixes", addressLines(a.Member.RoutedPrefixes), addressLines(b.Member.RoutedPrefixes))
	for _, warning := range warnings {
		box.Add(bodyText(warning))
	}
	if next.Profile.Mode == service.ModeForward {
		for _, rule := range next.Profile.Forwards {
			if old.Profile.Mode != service.ModeForward || !slices.Contains(old.Profile.Forwards, rule) {
				box.Add(c.forwardLabel(rule))
			}
		}
	}
	if !slices.Equal(old.Entrypoints(), next.Entrypoints()) && len(next.Entrypoints()) > 0 {
		box.Add(kvRow(c.T("identity.peers"), monoText(strings.Join(next.Entrypoints(), "\n"))))
	}
	if !slices.Equal(old.Info.Listen, next.Info.Listen) || (old.Info.Listen == nil) != (next.Info.Listen == nil) {
		box.Add(kvRow(c.T("paths.listen"), bodyText(c.listenerText(next.Info))))
	}
	if old.Info.Relay != next.Info.Relay && next.Info.Relay {
		box.Add(bodyText(c.T("identity.relayAllowed")))
	}

	return box
}

func (c *client) deploymentSummary(rec profile.Record) *fyne.Container {
	box := container.NewVBox(bodyText(c.routeScope(rec)), c.identityFields(rec))
	listen := c.listenerText(rec.Info)
	box.Add(kvRow(c.T("paths.listen"), bodyText(listen)))
	if rec.Profile.Mode == service.ModeForward {
		for _, rule := range rec.Profile.Forwards {
			box.Add(c.forwardLabel(rule))
		}
		box.Add(widget.NewLabel(c.T("network.subnets")))
	} else {
		box.Add(widget.NewLabel(c.T("network.routes")))
	}
	routes := c.fixedRouteRows(rec)
	for _, route := range rec.Imports() {
		routes.Add(c.routeRow(route))
	}
	if len(routes.Objects) == 0 {
		routes.Add(bodyText(c.T("route.empty")))
	}
	box.Add(routes)
	policy := rec.Paths()
	box.Add(kvRow(c.T("lookup.pathPolicy"), bodyText(c.translateLabel(policy.Default.String()))))
	for _, ip := range slices.SortedFunc(maps.Keys(policy.Peers), netip.Addr.Compare) {
		box.Add(kvRow(c.translateLabel(policy.Peers[ip].String()), monoText(ip.String())))
	}
	if f := rec.Filter(); f != nil {
		rules := container.NewVBox()
		for i, dir := range [][]firewall.Rule{f.Inbound, f.Outbound} {
			key := "firewall.inbound"
			if i == 1 {
				key = "firewall.outbound"
			}
			rules.Add(heading(c.T(key)))
			if len(dir) == 0 {
				rules.Add(bodyText(c.T("firewall.empty")))
			}
			for _, r := range dir {
				rules.Add(c.ruleSummary(r))
			}
		}
		box.Add(widget.NewAccordion(widget.NewAccordionItem(c.T("network.firewall")+" · "+c.T("firewall.summary", len(f.Inbound), len(f.Outbound)), rules)))
		for _, warning := range c.filterWarnings(nil, f) {
			box.Add(bodyText(warning))
		}
	} else {
		box.Add(bodyText(c.T("firewall.off")))
	}
	return box
}

func (c *client) listenerText(info service.ProfileInfo) string {
	listen := c.T("paths.automatic")
	if info.Listen != nil {
		var listed []string
		for _, ep := range info.Listen {
			listed = append(listed, ep.Network+"://"+ep.Address.String())
		}
		listen = cmp.Or(strings.Join(listed, "\n"), c.T("label.none"))
	}
	return listen
}
