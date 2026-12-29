package ui

import (
	"bytes"
	"cmp"
	"strings"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/client/internal/issuer"
	"gopkg.d7z.net/waysplice/client/internal/profile"
	"gopkg.d7z.net/waysplice/internal/limits"
	"gopkg.d7z.net/waysplice/pki"
	"gopkg.d7z.net/waysplice/service"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
)

type deploymentTarget struct {
	member pki.Identity
	apply  func(profile.Record) error
}

func (s *signing) editTemplate(a issuer.Authority, name string, config []byte, target *deploymentTarget) {
	cluster := a.Plan()
	title := s.T("ca.override")
	body := container.NewVBox()
	var input *formEntry
	if target == nil {
		title = name
		if name == "" {
			title = s.T("template.new")
			input = newFormEntry()
			input.SetPlaceHolder(s.T("template.name"))
			body.Add(input)
		}
		scope := a.Scope()
		body.Add(bodyText(s.T("ca.routeScope") + " · " + cmp.Or(addressLines(scope.RoutedPrefixes), s.T("label.none"))))
		body.Add(bodyText(s.T("ca.pools") + " · " + cmp.Or(addressLines(scope.AnycastPools), s.T("label.none"))))
	}
	sections := container.NewVBox()
	body.Add(sections)
	e := s.edit(title, body)
	draft := profile.Record{Profile: service.Profile{Config: config}}
	e.dirty = func() bool { return input != nil && input.Text != "" || !bytes.Equal(config, draft.Profile.Config) }
	export := s.copyAndExport(s.T("export.copy"), s.T("export.title"), cmp.Or(name, "node")+".yml", func() string {
		return string(draft.Profile.Config)
	})
	load := func(raw []byte) error {
		p := service.Profile{Config: raw}
		var info service.ProfileInfo
		var err error
		if target == nil {
			info, err = service.InspectClusterTemplate(raw, cluster)
		} else {
			info, err = service.InspectTemplate(&p, cluster, target.member)
		}
		if err != nil {
			return err
		}
		draft = profile.Record{Profile: p, Base: info}.Imported()
		sections.Objects = s.templateSections(draft)
		sections.Refresh()
		e.message.Hide()
		e.submit.Enable()
		export.Show()
		return nil
	}
	e.saveTemplate = func(next profile.Record) error {
		data, err := next.Deployment().ExportTemplate(&next.Profile.Overrides.DenyList)
		if err != nil {
			return err
		}
		return load(data)
	}
	body.Add(action(s.T("ca.yml"), theme.DocumentCreateIcon(), func() {
		s.editNodeYAML(draft.Profile.Config, func(raw []byte) error {
			if err := load(raw); err != nil {
				return err
			}
			s.popPages(e)
			return nil
		})
	}))
	body.Add(action(s.T("ca.importYAML"), theme.FolderOpenIcon(), func() { s.readFile(limits.Profile, load) }))
	body.Add(export)
	if err := load(config); err != nil {
		e.fail(s.Explain(err))
		e.submit.Disable()
		export.Hide()
		if target != nil {
			sections.Add(bodyText(s.T("identity.prefixes") + " · " + cmp.Or(addressLines(target.member.RoutedPrefixes), s.T("label.none"))))
			sections.Add(bodyText(s.T("identity.allowedVIP") + " · " + cmp.Or(addressLines(target.member.AnycastIPs), s.T("label.none"))))
			if data, removed, err := service.RestrictTemplate(config, target.member); err == nil && len(removed) > 0 {
				fix := action(s.T("ca.adjust"), theme.DocumentCreateIcon(), func() {
					s.confirm(s.T("ca.withdraw")+"\n"+strings.Join(removed, "\n"), s.T("ca.adjust"), func() {
						if err := load(data); err != nil {
							e.fail(s.Explain(err))
						}
					})
				})
				sections.Add(fix)
			}
		}
	}
	e.submit.SetText(s.T("action.save"))
	e.submit.OnTapped = func() {
		if target != nil {
			if err := target.apply(draft); err != nil {
				e.fail(s.Explain(err))
			}
			return
		}
		key := name
		if input != nil {
			key = strings.TrimSpace(input.Text)
			if _, ok := a.Templates[key]; ok {
				e.fail(s.T("error.duplicate"))
				return
			}
			if key == "" {
				e.fail(s.T("error.name"))
				return
			}
		}
		s.editCA(a, e.parent, func(next *issuer.Authority) error { return next.SetTemplate(key, draft.Profile.Config) })
	}
}

func (s *signing) templateSections(draft profile.Record) []fyne.CanvasObject {
	mode := "VPN"
	if draft.Info.Mode == service.ModeForward {
		mode = s.T("network.forward")
	}
	settings := newRowButton(s.T("settings.title"), theme.SettingsIcon(), func() { s.connectionSettings(draft) })
	return []fyne.CanvasObject{
		settings.withLabel(bodyText(mode)),
		s.pathActions(draft),
		action(s.T("deny.title"), theme.AccountIcon(), func() { s.denyPeers(draft, waysplice.PeerID{}) }),
		action(s.T("deny.certificates"), theme.CancelIcon(), func() { s.denyCertificates(draft) }),
		action(s.T("advanced.title"), theme.SettingsIcon(), func() { s.advanced(draft) }),
		action(s.T("network.routes"), theme.ListIcon(), func() { s.routes(draft, s.T("network.routes")) }),
		action(s.T("network.firewall"), theme.SettingsIcon(), func() { s.firewall(draft) }),
	}
}

func (s *signing) deployment(r issuer.Record) *fyne.Container {
	p := service.Profile{Config: r.Config}
	info, err := service.InspectTemplate(&p, s.CAs[r.ClusterID].Plan(), r.Member)
	if err != nil {
		return container.NewVBox(bodyText(s.Explain(err)), monoText(string(r.Config)))
	}
	return s.deploymentDetails(profile.Record{Base: info, Profile: p}.Imported())
}

func (s *signing) deploymentDetails(rec profile.Record) *fyne.Container {
	body := container.NewVBox(bodyText(s.routeScope(rec)))
	s.appendDeployment(body, rec)
	body.Add(widget.NewAccordion(widget.NewAccordionItem("node.yml", monoText(string(rec.Profile.Config)))))
	return body
}
