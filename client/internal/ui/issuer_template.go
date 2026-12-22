package ui

import (
	"bytes"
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

func (s *signing) template(a issuer.Authority, member pki.Identity, config []byte, apply func([]byte)) {
	cluster := a.Plan()
	title := s.T("ca.override")
	if apply == nil {
		member = a.TemplateMember(cluster)
		title = s.T("ca.template")
	}
	body := container.NewVBox()
	e := s.edit(title, body)
	draft := profile.Record{Profile: service.Profile{Config: config}}
	e.dirty = func() bool { return !bytes.Equal(config, draft.Profile.Config) }
	var refresh func()
	load := func(raw []byte) error {
		p := service.Profile{Config: raw}
		info, err := service.InspectTemplate(&p, cluster, member)
		if err != nil {
			return err
		}
		draft.Profile, draft.Base = p, info
		draft = draft.Imported()
		refresh()
		return nil
	}
	e.saveTemplate = func(next profile.Record) error {
		var options *service.TemplateOptions
		if ids := next.Profile.Overrides.DenyPeers; ids != nil {
			announced := next.Settings().Announcements
			options = &service.TemplateOptions{Advertise: announced.Prefixes, AnycastIPs: announced.AnycastIPs, DenyPeers: &ids}
		}
		data, err := next.Deployment().ExportTemplate(options)
		if err != nil {
			return err
		}
		return load(data)
	}
	refresh = func() {
		e.message.Hide()
		e.submit.Enable()
		body.RemoveAll()
		if draft.Info.Mode != "" {
			mode := "VPN"
			if draft.Info.Mode == service.ModeForward {
				mode = s.T("network.forward")
			}
			body.Add(newRowButton(s.T("settings.title"), theme.SettingsIcon(), func() { s.connectionSettings(draft) }).withLabel(bodyText(mode)))
			body.Add(s.pathActions(draft))
			body.Add(action(s.T("deny.title"), theme.AccountIcon(), func() { s.denyPeers(draft, waysplice.PeerID{}) }))
			body.Add(action(s.T("advanced.title"), theme.SettingsIcon(), func() { s.advanced(draft) }))
			body.Add(action(s.T("network.routes"), theme.ListIcon(), func() { s.routes(draft, s.T("network.routes")) }))
			body.Add(action(s.T("network.firewall"), theme.SettingsIcon(), func() { s.firewall(draft) }))
		}
		body.Add(action(s.T("ca.yml"), theme.DocumentCreateIcon(), func() {
			input := newFormEntry()
			input.MultiLine = true
			input.SetMinRowsVisible(12)
			input.SetText(string(draft.Profile.Config))
			form := s.edit("node.yml", input)
			form.watch(input)
			form.submit.OnTapped = func() {
				if err := load([]byte(input.Text)); err != nil {
					form.fail(s.Explain(err))
					return
				}
				s.popPages(e)
			}
		}))
		body.Add(action(s.T("ca.importYAML"), theme.FolderOpenIcon(), func() { s.readFile(limits.Profile, load) }))
		body.Add(s.copyAndExport(s.T("export.copy"), s.T("export.title"), "node.yml", func() string { return string(draft.Profile.Config) }))
	}
	if err := load(config); err != nil {
		refresh()
		e.fail(s.Explain(err))
		e.submit.Disable()
		if data, removed, err := service.RestrictTemplate(config, member); err == nil && len(removed) > 0 {
			fix := action(s.T("ca.adjust"), theme.DocumentCreateIcon(), func() {
				s.confirm(s.T("ca.withdraw")+"\n"+strings.Join(removed, "\n"), s.T("ca.adjust"), func() {
					if err := load(data); err != nil {
						e.fail(s.Explain(err))
					}
				})
			})
			body.Add(fix)
		}
	}
	e.submit.SetText(s.T("action.save"))
	e.submit.OnTapped = func() {
		data := draft.Profile.Config
		if apply != nil {
			apply(data)
			s.popPages(e.parent)
			return
		}
		s.editCA(a, e.parent, func(next *issuer.Authority) error { return next.SetTemplate(data) })
	}
}

func (s *signing) deployment(r issuer.Record) *fyne.Container {
	body := container.NewVBox()
	info, err := service.InspectTemplate(&service.Profile{Config: r.Config}, s.CAs[r.ClusterID].Plan(), r.Member)
	if err == nil {
		rec := profile.Record{Base: info, Profile: service.Profile{Config: r.Config}}
		rec = rec.Imported()
		body.Add(bodyText(s.routeScope(rec)))
		s.appendDeployment(body, rec)
	} else {
		body.Add(bodyText(s.Explain(err)))
	}
	body.Add(widget.NewAccordion(widget.NewAccordionItem("node.yml", monoText(string(r.Config)))))
	return body
}
