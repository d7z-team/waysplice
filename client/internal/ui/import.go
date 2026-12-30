package ui

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"io"
	"slices"
	"strings"
	"time"

	"gopkg.d7z.net/waysplice/client/internal/issuer"
	"gopkg.d7z.net/waysplice/client/internal/platform"
	"gopkg.d7z.net/waysplice/client/internal/profile"
	"gopkg.d7z.net/waysplice/internal/limits"
	"gopkg.d7z.net/waysplice/service"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/storage"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
)

type inputPrompt struct {
	title       string
	extensions  []string
	failure     string
	alternative *fyne.MenuItem
}

func (p inputPrompt) failureKey() string {
	return cmp.Or(p.failure, "import.failed")
}

func chooseInput[T any](c *client, prompt inputPrompt, read func(io.Reader) (T, error), use func(T) error) {
	if c.busy || c.update.State == platform.Stopping {
		return
	}
	body := container.NewVBox()
	d := c.newDialog(prompt.title, "", body)
	d.cancel.SetText(c.T("action.cancel"))
	body.Add(action(c.T("import.file"), theme.FolderOpenIcon(), func() {
		d.close()
		openFile(c, prompt, read, use)
	}))
	body.Add(action(c.T("import.paste"), theme.ContentPasteIcon(), func() {
		d.close()
		text := c.app.Clipboard().Content()
		if strings.TrimSpace(text) == "" {
			c.details(c.T(prompt.failureKey()), bodyText(c.T("import.empty")))
			return
		}
		readInput(c, prompt.failureKey(), func() (T, error) { return read(strings.NewReader(text)) }, use)
	}))
	if item := prompt.alternative; item != nil {
		body.Add(action(item.Label, item.Icon, func() { d.close(); item.Action() }))
	}
	d.show()
}

func openFile[T any](c *client, prompt inputPrompt, read func(io.Reader) (T, error), use func(T) error) {
	if c.busy || c.update.State == platform.Stopping {
		return
	}
	page := c.page
	picker := dialog.NewFileOpen(func(reader fyne.URIReadCloser, err error) {
		if c.page != page || err != nil {
			if reader != nil {
				_ = reader.Close()
			}
			if err != nil && c.page == page {
				c.details(c.T("import.openFailed"), bodyText(c.Explain(err)))
			}
			return
		}
		if reader == nil {
			return
		}
		readInput(c, prompt.failureKey(), func() (T, error) {
			value, err := read(reader)
			return value, errors.Join(err, reader.Close())
		}, use)
	}, c.window)
	if !c.mobile && len(prompt.extensions) > 0 {
		picker.SetFilter(storage.NewExtensionFileFilter(prompt.extensions))
	}
	picker.SetTitleText(prompt.title)
	picker.SetConfirmText(c.T("action.open"))
	picker.SetDismissText(c.T("action.cancel"))
	c.showFileDialog(picker)
}

// Only the page that initiated the operation may consume its result.
func readInput[T any](c *client, failure string, read func() (T, error), use func(T) error) {
	page := c.page
	c.setBusy(true)
	go func() {
		value, err := read()
		fyne.Do(func() {
			c.setBusy(false)
			if c.page != page {
				return
			}
			if err == nil {
				err = use(value)
			}
			if err != nil {
				c.details(c.T(failure), bodyText(c.Explain(err)))
			}
		})
	}()
}

func (c *client) importConfig(previous *profile.Record, update bool) {
	title := "network.import"
	switch {
	case update:
		title = "action.update"
	case previous != nil && len(previous.CSR) > 0:
		title = "request.import"
	case previous != nil:
		title = "action.replace"
	}
	prompt := inputPrompt{title: c.T(title), extensions: []string{".yml", ".yaml"}}
	if previous != nil && !update {
		prompt.alternative = fyne.NewMenuItemWithIcon(c.T("import.separate"), theme.DocumentIcon(), func() { c.importCertificates(*previous) })
	}
	chooseInput(c, prompt, func(reader io.Reader) (profile.Record, error) {
		if update {
			return previous.Update(context.Background(), reader)
		}
		return profile.Import(context.Background(), reader, previous)
	}, func(rec profile.Record) error {
		c.confirmImport(rec, previous, update)
		return nil
	})
}

func (c *client) importCertificates(previous profile.Record) {
	pending := len(previous.CSR) > 0
	var draft service.Profile
	if pending {
		draft.Config = []byte(issuer.InitialNodeYAML)
	} else {
		draft.Node, draft.Grant = previous.Profile.Node, previous.Profile.Grant
	}
	initial := draft
	body := container.NewVBox()
	e := c.edit(c.T("import.separate"), body)
	e.submit.SetText(c.T("import.replace"))
	e.submit.Disable()
	e.dirty = func() bool {
		return len(draft.Root) > 0 || !profile.SameChains(draft, initial) || !bytes.Equal(draft.Config, initial.Config)
	}
	refresh := func() {
		if e.dirty() && len(draft.Node) > 0 && len(draft.Grant) > 0 && (!pending || len(draft.Root) > 0) {
			e.submit.Enable()
		} else {
			e.submit.Disable()
		}
	}
	addChain := func(part issuer.CertificatePart, label, file string, dst *[]byte) {
		original := *dst
		title := c.T(label)
		summary := bodyText(file)
		if !pending {
			summary.SetText(c.T("import.keep"))
		}
		use := func(delivery issuer.Delivery) error {
			if delivery.Part != part {
				return errors.New(c.T("import.expected", title))
			}
			*dst = delivery.PEM
			if !pending && profile.SamePEM(*dst, original) {
				summary.SetText(c.T("import.keep"))
			} else {
				summary.SetText(delivery.Issuer + " · " + delivery.Expires.Local().Format(time.DateOnly))
			}
			refresh()
			return nil
		}
		row := newRowButton(title, theme.FolderOpenIcon(), func() {
			chooseInput(c, inputPrompt{title: title, extensions: []string{".pem", ".crt", ".der"}}, issuer.ReadDelivery, use)
		})
		body.Add(row.withLabel(summary))
	}
	if pending {
		addChain(issuer.RootCertificate, "identity.root", "root.pem", &draft.Root)
	}
	addChain(issuer.NodeCertificate, "ca.nodeCert", "node.pem", &draft.Node)
	addChain(issuer.GrantCertificate, "ca.grantCert", "grant.pem", &draft.Grant)
	if pending {
		summary := bodyText(c.T("import.defaultVPN"))
		row := newRowButton("node.yml", theme.SettingsIcon(), func() {
			chooseInput(c, inputPrompt{title: "node.yml", extensions: []string{".yml", ".yaml"}}, func(r io.Reader) ([]byte, error) {
				data, err := limits.Profile.Read(r)
				if err != nil {
					return nil, err
				}
				return (service.Profile{Config: data}).ExportTemplate(nil)
			}, func(config []byte) error {
				draft.Config = config
				summary.SetText(c.T("label.selected"))
				refresh()
				return nil
			})
		})
		body.Add(row.withLabel(summary))
	}
	e.submit.OnTapped = func() { c.previewImport(draft, &previous, false) }
}

func (c *client) previewImport(p service.Profile, previous *profile.Record, update bool) {
	if c.busy || c.update.State == platform.Stopping {
		return
	}
	readInput(c, "import.failed", func() (profile.Record, error) {
		if update {
			return previous.UpdateProfile(context.Background(), p)
		}
		return profile.ImportProfile(context.Background(), p, previous)
	}, func(next profile.Record) error {
		c.confirmImport(next, previous, update)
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
	name := entryWithText(rec.Name)
	body := container.NewVBox(widget.NewLabel(c.T("import.name")), name,
		c.fingerprint(c.T("identity.root"), rec.Info.Root), c.deploymentSummary(rec))
	e := c.edit(c.T("import.check"), body)
	e.submit.SetText(c.T("import.confirm"))
	c.validateDisplayName(name, e.submit, "")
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
	body := container.NewVBox(wrappedHeading(rec.Name))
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

	var warnings []string
	var conflict error
	refresh := func() {
		draft.Profile = rec.Profile
		for category, choice := range choices {
			if choice.SelectedIndex() == 1 {
				draft.Restore(category)
			}
		}
		warnings = slices.Concat(c.firewallWarnings(previous.Firewall(), draft.Firewall()),
			c.defaultRouteWarnings(previous, draft), c.pathWarnings(previous, draft))
		preview.Objects = c.deploymentChanges(previous, draft, warnings).Objects
		preview.Refresh()
		summary.Objects = c.deploymentSummary(draft).Objects
		conflict = errors.Join(draft.ValidateListeners(), draft.ValidateUpstream(), draft.ValidateAnnouncements())
		if conflict != nil {
			preview.Add(bodyText(c.Explain(conflict)))
		}
		summary.Refresh()
		changed()
	}
	if updating {
		imported := rec.Imported()
		overrides := rec.Differences(imported)
		incoming := previous.Imported().Differences(imported)
		if rec.ValidateAnnouncements() != nil {
			incoming = append(incoming, profile.Announcements, profile.Forwards)
		}
		if rec.ValidateListeners() != nil {
			incoming = append(incoming, profile.Mode, profile.Listen, profile.Entrypoints)
		}
		if rec.ValidateUpstream() != nil {
			incoming = append(incoming, profile.Upstream, profile.Entrypoints)
		}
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
		if conflict != nil {
			e.fail(c.Explain(conflict))
			return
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
