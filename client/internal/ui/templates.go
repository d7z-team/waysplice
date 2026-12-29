package ui

import (
	"bytes"
	"maps"
	"slices"
	"strings"

	"gopkg.d7z.net/waysplice/client/internal/issuer"
	"gopkg.d7z.net/waysplice/client/internal/profile"
	"gopkg.d7z.net/waysplice/client/internal/workspace"
	"gopkg.d7z.net/waysplice/internal/limits"
	"gopkg.d7z.net/waysplice/service"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
)

func (s *signing) templates(id string) {
	s.browse(s.T("template.title"), func() fyne.CanvasObject {
		a := s.CAs[id]
		create := func(data []byte) { s.editTemplate(a, "", data, nil) }
		add := action(s.T("template.new"), theme.ContentAddIcon(), func() { create([]byte(issuer.InitialNodeYAML)) })
		imp := action(s.T("ca.importYAML"), theme.FolderOpenIcon(), func() {
			chooseInput(s.client, inputPrompt{title: s.T("ca.importYAML")}, limits.Profile.Read, func(data []byte) error {
				create(data)
				return nil
			})
		})
		body := container.NewVBox(wrappedHeading(s.caLabel(a, false)), container.New(&actionLayout{equal: true}, add, imp))
		plan := a.Plan()
		for _, name := range slices.Sorted(maps.Keys(a.Templates)) {
			data := a.Templates[name]
			info, err := service.InspectClusterTemplate(data, plan)
			label := "VPN"
			if info.Mode == service.ModeForward {
				label = s.T("network.forward")
			}
			if err != nil {
				label = s.Explain(err)
			}
			if name == a.DefaultTemplate {
				label = s.T("template.default") + " · " + label
			}
			row := newRowButton(name, theme.DocumentIcon(), func() { s.editTemplate(a, name, data, nil) })
			more := s.templateMenu(a, name, err == nil)
			body.Add(card(panel, container.NewBorder(nil, nil, nil, more, row.withLabel(bodyText(label)))))
		}
		return body
	})
}

func (s *signing) templateMenu(a issuer.Authority, name string, valid bool) *rowButton {
	var more *rowButton
	more = newRowButton(s.T("template.actions"), theme.MoreVerticalIcon(), func() {
		items := []*fyne.MenuItem{
			fyne.NewMenuItemWithIcon(s.T("template.duplicate"), theme.ContentCopyIcon(), func() { s.editTemplate(a, "", a.Templates[name], nil) }),
			fyne.NewMenuItemWithIcon(s.T("network.rename"), theme.DocumentCreateIcon(), func() {
				input := entryWithText(name)
				e := s.edit(s.T("network.rename"), container.NewVBox(bodyText(s.T("template.name")), input))
				e.watch(input)
				s.validateDisplayName(input, e.submit, name)
				e.submit.OnTapped = func() {
					value := strings.TrimSpace(input.Text)
					s.editCA(a, e.parent, func(next *issuer.Authority) error { return next.MoveTemplate(name, value) })
				}
			}),
		}
		if signers := s.grantSigners(a.ClusterID); valid && len(signers) > 0 {
			kind := signMember
			if len(s.identitySigners(a.RootID())) == 0 {
				kind = signGrant
			}
			items = append(items, fyne.NewMenuItemWithIcon(s.T("template.issue"), theme.AccountIcon(), func() {
				s.requests(s.CAs[signers[0]], kind, name)
			}))
		}
		if name != a.DefaultTemplate {
			if valid {
				items = append(items, fyne.NewMenuItemWithIcon(s.T("template.makeDefault"), theme.ConfirmIcon(), func() {
					s.editCA(a, s.page, func(next *issuer.Authority) error { return next.SetDefaultTemplate(name) })
				}))
			}
			items = append(items, fyne.NewMenuItemWithIcon(s.T("action.delete"), theme.DeleteIcon(), func() {
				s.confirm(s.T("template.delete", name), s.T("action.delete"), func() {
					s.editCA(a, s.page, func(next *issuer.Authority) error { return next.MoveTemplate(name, "") })
				})
			}))
		}
		s.showMenu(more, items, false)
	})
	return more
}

func (s *signing) updateDeployment(r issuer.Record) {
	a := s.CAs[r.ClusterID]
	body := container.NewVBox(wrappedHeading(r.Name))
	pick := s.openPage(s.T("template.update"), body, false)
	apply := func(draft profile.Record) error {
		config := draft.Profile.Config
		view := s.deploymentDetails(draft)
		view.Add(s.publicYAML("node.yml", "node", func() ([]byte, error) { return config, nil }))
		if r.Node != nil {
			signed := r.Inspection(s.Vault).Profile()
			signed.Config = config
			if _, err := service.InspectTemplate(&signed, a.Plan(), r.Member); err != nil {
				return err
			}
			view.Add(s.publicYAML(s.T("ca.signed"), workspace.PortableName(r.Name), signed.ExportSigned))
		}
		if r.Node != nil && !s.signingOnly {
			for _, rec := range s.records {
				if rec.Info.Cluster == r.ClusterID && rec.Info.Member.ID == r.Member.ID {
					view.Add(action(s.T("action.update"), theme.LoginIcon(), func() { s.previewImport(service.Profile{Config: config}, &rec, true) }))
				}
			}
		}
		s.popPages(pick.parent)
		s.openPage(s.T("template.update"), view, false)
		return nil
	}
	edit := func(data []byte) {
		s.editTemplate(a, "", data, &deploymentTarget{member: r.Member, apply: apply})
	}
	if len(r.Config) > 0 {
		body.Add(action(s.T("template.previous"), theme.HistoryIcon(), func() { edit(r.Config) }))
	}
	for _, name := range slices.Sorted(maps.Keys(a.Templates)) {
		body.Add(action(name, theme.DocumentIcon(), func() { edit(a.Templates[name]) }))
	}
}

func (c *client) networkTemplates(rec profile.Record, config []byte) {
	c.loadSigning(func(s *signing) {
		s.browse(c.T("template.title"), func() fyne.CanvasObject {
			body := container.NewVBox()
			var clusters int
			for _, id := range s.order {
				a := s.CAs[id]
				if a.Role != issuer.Cluster {
					continue
				}
				clusters++
				body.Add(action(c.T("template.saveAs", s.caLabel(a, false)), theme.DocumentSaveIcon(), func() {
					s.editTemplate(a, "", config, nil)
				}))
				if id == rec.Info.Cluster {
					body.Add(heading(c.T("template.apply")))
					for _, name := range slices.Sorted(maps.Keys(a.Templates)) {
						body.Add(action(name, theme.DocumentIcon(), func() {
							c.previewImport(service.Profile{Config: a.Templates[name]}, &rec, true)
						}))
					}
				}
			}
			if clusters == 0 {
				body.Add(bodyText(c.T("ca.emptyCluster")))
			}
			body.Add(c.copyAndExport(c.T("action.copy"), c.T("action.save"), "node.yml", func() string { return string(config) }))
			return body
		})
	})
}

// Keep edits per choice for this issuance only.
func (s *signing) deploymentPicker(body *fyne.Container, cluster issuer.Authority, req *issuanceDraft, read func() bool) func() {
	type choice struct {
		name            string
		original, draft []byte
	}
	var labels []string
	var choices []choice
	index := 0
	add := func(label, name string, config []byte) {
		labels = append(labels, label)
		choices = append(choices, choice{name, config, config})
	}
	if req.kind == signGrant {
		add(s.T("template.none"), "", nil)
	}
	if req.Previous != "" && len(req.Config) > 0 {
		index = len(choices)
		add(s.T("template.previous"), "", req.Config)
	}
	for _, name := range slices.Sorted(maps.Keys(cluster.Templates)) {
		if name == req.templateName {
			index = len(choices)
		}
		add(name+".yml", name, cluster.Templates[name])
	}
	choose := widget.NewSelect(labels, nil)
	changed := bodyText(s.T("template.customized"))
	editDeployment := func() {
		keep := s.page
		s.editTemplate(cluster, "", req.Config, &deploymentTarget{member: req.Member, apply: func(draft profile.Record) error {
			choices[choose.SelectedIndex()].draft = draft.Profile.Config
			choose.OnChanged(choose.Selected)
			s.popPages(keep)
			return nil
		}})
	}
	edit := action(s.T("ca.override"), theme.SettingsIcon(), func() {
		if read() {
			editDeployment()
		}
	})
	choose.OnChanged = func(string) {
		i := choose.SelectedIndex()
		if i < 0 {
			return
		}
		selected := choices[i]
		req.Config, req.templateName = selected.draft, selected.name
		if bytes.Equal(req.Config, selected.original) {
			changed.Hide()
		} else {
			changed.Show()
		}
		if selected.name == "" && selected.original == nil {
			edit.Hide()
		} else {
			edit.Show()
		}
	}
	choose.SetSelectedIndex(index)
	body.Add(bodyText(s.T("template.title")))
	body.Add(choose)
	body.Add(changed)
	body.Add(edit)
	return editDeployment
}
