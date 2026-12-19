package ui

import (
	"bytes"
	"net/netip"
	"strings"

	"gopkg.d7z.net/waysplice/client/internal/issuer"
	"gopkg.d7z.net/waysplice/client/internal/profile"
	"gopkg.d7z.net/waysplice/internal/limits"
	"gopkg.d7z.net/waysplice/pki"
	"gopkg.d7z.net/waysplice/service"

	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
)

var emptyTemplate = profile.Record{ID: "template"}

func (s *signing) template(a issuer.Authority, member pki.Identity, config []byte, apply func([]byte)) {
	cluster := a.Plan()
	if apply == nil {
		member = a.TemplateMember(cluster)
	}
	body := container.NewVBox()
	title := s.T("ca.template")
	if apply != nil {
		title = s.T("ca.override")
	}
	e := s.edit(title, body)
	draft := emptyTemplate
	e.dirty = func() bool { return !bytes.Equal(config, draft.Profile.Config) }
	draft.Profile.Config = config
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
		data, err := next.Deployment().ExportTemplate(nil)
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
			body.Add(newRowButton(s.T("identity.peers"), theme.LoginIcon(), func() { s.editEntrypoints(draft) }).withLabel(bodyText(s.entryHint(draft))))
			body.Add(newRowButton(s.T("paths.listen"), theme.StorageIcon(), func() { s.templateHost(draft, load) }).withLabel(bodyText(s.listenerText(draft.Info))))
			body.Add(action(s.T("network.paths"), theme.GridIcon(), func() { s.pathPolicy(draft) }))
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
		body.Add(action(s.T("export.yaml"), theme.DocumentSaveIcon(), func() { s.saveFile("node.yml", bytes.Clone(draft.Profile.Config), false) }))
	}
	if err := load(config); err != nil {
		refresh()
		e.fail(s.Explain(err))
		e.submit.Disable()
	}
	e.submit.SetText(s.T("action.save"))
	e.submit.OnTapped = func() {
		data := draft.Profile.Config
		if apply != nil {
			apply(data)
			s.popPages(e.parent)
			return
		}
		s.commit(func(v *issuer.Vault) error { return v.SetTemplate(a.ID(), data) }, func() { s.authority(s.CAs[a.ID()]) })
	}
}

func (s *signing) templateHost(draft profile.Record, load func([]byte) error) {
	info := draft.Info
	mode := widget.NewRadioGroup([]string{s.T("ca.keep"), s.T("paths.automatic"), s.T("ca.udp")}, nil)
	mode.Required = true
	mode.SetSelected(mode.Options[0])
	port := newFormEntry()
	port.SetPlaceHolder("4242")
	port.Hide()
	mode.OnChanged = func(label string) {
		if label == mode.Options[2] {
			port.Show()
		} else {
			port.Hide()
		}
	}
	body := container.NewVBox(bodyText(s.listenerText(info)), mode, port)
	routes := s.valueField("CIDR", strings.Fields(addressLines(info.Advertise)), normalizePrefix)
	ips := s.valueField("IPv4 / IPv6", strings.Fields(addressLines(info.AnycastIPs)), normalizeIP)
	if len(info.Member.RoutedPrefixes) > 0 {
		body.Add(bodyText("routes.advertise"))
		body.Add(monoText(addressLines(info.Member.RoutedPrefixes)))
		body.Add(routes.Container)
	}
	if len(info.Member.AnycastIPs) > 0 {
		body.Add(bodyText("anycast_ips"))
		body.Add(monoText(addressLines(info.Member.AnycastIPs)))
		body.Add(ips.Container)
	}
	e := s.edit(s.T("paths.listen"), body)
	e.watch(mode, port, routes, ips)
	e.submit.OnTapped = func() {
		var opts service.TemplateOptions
		switch mode.Selected {
		case mode.Options[1]:
			opts.UDPPort = new(uint16)
		case mode.Options[2]:
			n, ok := portNumber(port.Text)
			if !ok || n == 0 {
				e.fail(s.T("error.port"))
				return
			}
			opts.UDPPort = &n
		}
		var err error
		opts.Advertise, err = parseValues(routes, netip.ParsePrefix)
		if err != nil {
			e.fail(s.Explain(err))
			return
		}
		opts.AnycastIPs, err = parseValues(ips, netip.ParseAddr)
		if err != nil {
			e.fail(s.Explain(err))
			return
		}
		data, err := draft.Deployment().ExportTemplate(&opts)
		if err == nil {
			err = load(data)
		}
		if err != nil {
			e.fail(s.Explain(err))
			return
		}
		s.popPages(e.parent)
	}
}
