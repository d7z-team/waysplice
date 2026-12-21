package ui

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"net/netip"
	"slices"
	"strings"
	"time"

	"gopkg.d7z.net/waysplice/client/internal/issuer"
	"gopkg.d7z.net/waysplice/client/internal/profile"
	"gopkg.d7z.net/waysplice/client/internal/workspace"
	"gopkg.d7z.net/waysplice/internal/limits"
	"gopkg.d7z.net/waysplice/pki"
	"gopkg.d7z.net/waysplice/service"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
)

func memberAddresses(v4, v6 *formEntry) (pki.Addresses, error) {
	var pair pki.Addresses
	var err error
	if pair.IPv4, err = netip.ParseAddr(strings.TrimSpace(v4.Text)); err != nil {
		return pair, err
	}
	pair.IPv6, err = netip.ParseAddr(strings.TrimSpace(v6.Text))
	return pair, err
}

func (s *signing) issuanceTitle(r issuer.Record) string {
	switch {
	case r.IdentityID == "":
		return s.T("ca.grantOnly")
	case r.GrantID == "":
		return s.T("ca.nodeOnly")
	default:
		return s.T("ca.enroll")
	}
}

func (s *signing) enroll(base issuer.Record) {
	start := func(data []byte, name string, local bool) error {
		csr, err := pki.ParseCSR(data)
		if err != nil {
			return err
		}
		r := base
		r.CSR = csr.Raw
		r.Name = cmp.Or(name, csr.Subject.CommonName)
		s.memberForm(issuer.Request{Record: r, Approved: sha256.Sum256(csr.RawSubjectPublicKeyInfo)}, local)
		return nil
	}
	input := newFormEntry()
	input.MultiLine = true
	input.SetMinRowsVisible(4)
	input.SetPlaceHolder("-----BEGIN CERTIFICATE REQUEST-----")
	body := container.NewVBox(action(s.T("ca.csr"), theme.FolderOpenIcon(), func() {
		s.readFile(limits.CertificateFile, func(data []byte) error { return start(data, "", false) })
	}), input)
	if base.IdentityID != "" && base.GrantID != "" {
		body.Add(action(s.T("ca.local"), theme.AccountIcon(), func() {
			s.requestForm(func(rec profile.Record) {
				s.records = append(s.records, rec)
				s.sortRecords()
				s.homeDirty = true
				s.setBusy(false)
				if err := start(rec.CSR, rec.Name, true); err != nil {
					s.page.fail(s.Explain(err))
				}
			})
		}))
	}
	for _, rec := range s.records {
		if len(rec.CSR) == 0 {
			continue
		}
		body.Add(newRowButton(rec.Name, theme.DocumentIcon(), func() {
			if err := start(rec.CSR, rec.Name, true); err != nil {
				s.page.fail(s.Explain(err))
			}
		}).withLabel(bodyText(s.T("request.pending"))))
	}
	e := s.edit(s.issuanceTitle(base), body)
	e.watch(input)
	e.submit.SetText(s.T("action.open"))
	e.submit.Disable()
	input.OnChanged = func(text string) {
		if strings.TrimSpace(text) == "" {
			e.submit.Disable()
		} else {
			e.submit.Enable()
		}
	}
	e.submit.OnTapped = func() {
		if err := start([]byte(input.Text), "", false); err != nil {
			e.fail(s.Explain(err))
		}
	}
}

func (s *signing) memberForm(req issuer.Request, local bool) {
	name := entryWithText(req.Name)
	name.SetPlaceHolder(s.T("ca.name"))
	years := entryWithText("1")
	body := container.NewVBox(name, bodyText(s.T("ca.years")), years)
	cluster := s.CAs[req.ClusterID]
	var v4, v6 *formEntry
	both := req.IdentityID != "" && req.GrantID != ""
	var routes, vips *valueList
	var groups func() []string
	watch := []fyne.CanvasObject{name, years}
	if both {
		signers := s.identitySigners(cluster)
		if len(signers) == 0 {
			s.details(s.T("ca.enroll"), bodyText(s.T("ca.missing")))
			return
		}
		labels := make([]string, len(signers))
		selected := -1
		for i, a := range signers {
			labels[i] = s.T("ca."+string(a.Role)) + " · " + a.Name
			if slices.Contains(labels[:i], labels[i]) {
				labels[i] += " · " + a.ID()[:8]
			}
			if a.ID() == req.IdentityID {
				selected = i
			}
		}
		if len(signers) == 1 && selected == 0 {
			body.Add(kvRow(s.T("ca.identitySigner"), bodyText(labels[0])))
		} else {
			picker := widget.NewSelect(labels, nil)
			picker.PlaceHolder = s.T("ca.identitySigner")
			if selected >= 0 {
				picker.SetSelectedIndex(selected)
			}
			picker.OnChanged = func(string) { req.IdentityID = signers[picker.SelectedIndex()].ID() }
			body.Add(bodyText(s.T("ca.identitySigner")))
			body.Add(picker)
			watch = append(watch, picker)
		}
	} else if req.IdentityID != "" {
		body.Add(kvRow(s.T("ca.identitySigner"), bodyText(s.CAs[req.IdentityID].Name)))
	}
	if req.GrantID != "" {
		a := s.CAs[req.GrantID]
		body.Add(kvRow(s.T("ca.grant"), bodyText(a.Name)))
		v4, v6 = newFormEntry(), newFormEntry()
		v4.SetPlaceHolder("IPv4")
		v6.SetPlaceHolder("IPv6")
		pair := req.Member.Addresses
		if req.Previous == "" {
			pair = s.Suggest(a)
		} else {
			v4.Disable()
			v6.Disable()
		}
		if pair.IPv4.IsValid() {
			v4.SetText(pair.IPv4.String())
		}
		if pair.IPv6.IsValid() {
			v6.SetText(pair.IPv6.String())
		}
		body.Add(bodyText(s.T("ca.addresses")))
		body.Add(v4)
		body.Add(v6)
		control, values := s.grantGroups(body, a, req.Member.Groups)
		groups = values
		routes = s.valueField("CIDR", addressStrings(req.Member.RoutedPrefixes), normalizePrefix)
		vips = s.valueField("IPv4 / IPv6", addressStrings(req.Member.AnycastIPs), normalizeIP)
		permissions := container.NewVBox(bodyText(s.T("identity.prefixes")), routes.Container,
			bodyText(s.T("identity.allowedVIP")), vips.Container, bodyText(s.T("ca.permissionHint")))
		body.Add(widget.NewAccordion(widget.NewAccordionItem(s.T("ca.permissions"), permissions)))
		watch = append(watch, v4, v6, control, routes, vips)
	}
	e := s.edit(s.issuanceTitle(req.Record), body)
	e.watch(watch...)
	dirty := e.dirty
	initial := req.Config
	e.dirty = func() bool { return dirty() || !bytes.Equal(initial, req.Config) }
	read := func() bool {
		if both && !s.CAs[req.IdentityID].CanSign(time.Now()) {
			e.fail(s.T("ca.identitySigner"))
			return false
		}
		expires, ok := certificateExpiry(time.Now().UTC().Truncate(time.Second), years)
		if !ok {
			e.fail(s.T("ca.invalidTerm"))
			return false
		}
		req.Expires = expires
		req.Name = strings.TrimSpace(name.Text)
		req.Member.ID = req.Approved
		if req.GrantID != "" {
			req.Member.Network = cluster.Plan().Network()
			req.Member.Groups = groups()
			var err error
			req.Member.Addresses, err = memberAddresses(v4, v6)
			if err == nil {
				req.Member.RoutedPrefixes, err = parseValues(routes, netip.ParsePrefix)
			}
			if err == nil {
				req.Member.AnycastIPs, err = parseValues(vips, netip.ParseAddr)
			}
			if err != nil {
				e.fail(s.Explain(err))
				return false
			}
		}
		return true
	}
	if both {
		body.Add(action(s.T("ca.override"), theme.SettingsIcon(), func() {
			if read() {
				s.template(cluster, req.Member, req.Config, func(data []byte) { req.Config = data })
			}
		}))
	}
	e.submit.SetText(s.T("ca.review"))
	e.submit.OnTapped = func() {
		if !read() {
			return
		}
		r, _, err := s.Prepare(req)
		if err != nil {
			e.fail(s.Explain(err))
			return
		}
		e.message.Hide()
		s.review(issuer.Request{Record: r, Approved: req.Approved}, local)
	}
}

func (s *signing) memberSummary(r issuer.Record) *fyne.Container {
	body := container.NewVBox(heading(r.Name))
	if r.IdentityID != "" {
		a := s.CAs[r.IdentityID]
		body.Add(kvRow(s.T("ca.identitySigner"), bodyText(s.T("ca."+string(a.Role))+" · "+a.Name)))
	}
	if r.GrantID != "" {
		body.Add(kvRow(s.T("ca.grant"), bodyText(s.CAs[r.GrantID].Name)))
		body.Add(kvRow("IPv4", monoText(r.Member.IPv4.String())))
		body.Add(kvRow("IPv6", monoText(r.Member.IPv6.String())))
		if len(r.Member.Groups) > 0 {
			body.Add(kvRow(s.T("identity.groups"), bodyText(strings.Join(r.Member.Groups, ", "))))
		}
		if len(r.Member.RoutedPrefixes) > 0 {
			body.Add(kvRow(s.T("identity.prefixes"), monoText(addressLines(r.Member.RoutedPrefixes))))
		}
		if len(r.Member.AnycastIPs) > 0 {
			body.Add(kvRow(s.T("identity.allowedVIP"), monoText(addressLines(r.Member.AnycastIPs))))
		}
	}
	if !r.Expires.IsZero() {
		body.Add(kvRow(s.T("ca.expires"), bodyText(r.Expires.Local().Format(time.DateTime))))
	}
	if len(r.Config) > 0 {
		info, err := service.InspectTemplate(&service.Profile{Config: r.Config}, s.CAs[r.ClusterID].Plan(), r.Member)
		if err == nil {
			body.Add(kvRow(s.T("identity.peers"), bodyText(s.entryHint(profile.Record{Base: info, Info: info}))))
			body.Add(s.nodeSummary(info.Settings(service.NodeOverrides{})))
		}
		body.Add(widget.NewAccordion(widget.NewAccordionItem("node.yml", monoText(string(r.Config)))))
	}
	return body
}

func (s *signing) review(req issuer.Request, local bool) {
	body := s.memberSummary(req.Record)
	body.Add(s.fingerprint("SPKI", req.Approved.String()))
	checked := widget.NewCheck(s.T("ca.checked"), nil)
	if !local {
		body.Add(checked)
	}
	pass, other := secretField(s.T("ca.password")), secretField(s.T("ca.grant")+" · "+s.T("ca.different"))
	body.Add(pass)
	if req.IdentityID != "" && req.GrantID != "" {
		body.Add(other)
	}
	e := s.edit(s.T("ca.review"), body)
	e.submit.SetText(s.T("ca.issue"))
	if !local {
		e.submit.Disable()
		checked.OnChanged = func(yes bool) {
			if yes {
				e.submit.Enable()
			} else {
				e.submit.Disable()
			}
		}
	}
	e.submit.OnTapped = func() {
		if !local && !checked.Checked {
			return
		}
		secret, grant := pass.Text, cmp.Or(other.Text, pass.Text)
		pass.SetText("")
		other.SetText("")
		var result issuer.Record
		s.commit(func(v *issuer.Vault) error {
			var err error
			result, err = v.Issue(req, secret, grant)
			return err
		}, func() {
			s.authority(s.CAs[cmp.Or(result.GrantID, result.IdentityID)])
			s.record(result)
			if local && result.Previous == "" && result.IdentityID != "" && result.GrantID != "" {
				s.offerImport(result, false)
			}
		})
	}
}

func (s *signing) record(r issuer.Record) {
	body := s.memberSummary(r)
	body.Add(kvRow(s.T("ca.issued"), bodyText(r.Issued.Local().Format(time.DateTime))))
	if len(r.CSR) == 0 {
		s.openPage(s.T("ca.reserved"), body, false)
		return
	}
	ids := container.NewVBox(s.fingerprint("SPKI", r.Member.ID.String()))
	if a, ok := s.CAs[r.ClusterID]; ok {
		ids.Add(s.fingerprint(s.T("identity.root"), a.RootID()))
		ids.Add(s.fingerprint(s.T("identity.cluster"), a.ID()))
	}
	body.Add(widget.NewAccordion(widget.NewAccordionItem(s.T("identity.fingerprints"), ids)))
	item := r.Inspection(s.Vault)
	body.Add(action(s.T("action.details"), theme.InfoIcon(), func() { s.inspect(item) }))
	if r.Grant != nil && r.Node != nil {
		name := workspace.PortableName(r.Name)
		if r.Previous != "" {
			body.Add(s.publicYAML(s.T("ca.replacement"), name+"-certs", item.Profile(true).ExportSigned))
		}
		body.Add(s.publicYAML(s.T("ca.signed"), name, item.Profile(false).ExportSigned))
		if local := s.localRecord(r); local != nil {
			if len(local.CSR) == 0 {
				body.Add(action(s.T("action.replace"), theme.LoginIcon(), func() { s.offerImport(r, false) }))
				body.Add(action(s.T("action.update"), theme.LoginIcon(), func() { s.offerImport(r, true) }))
			} else {
				body.Add(action(s.T("request.import"), theme.LoginIcon(), func() { s.offerImport(r, false) }))
			}
		}
	} else if r.Node != nil {
		body.Add(s.copyAndExport(s.T("action.copy"), s.T("ca.chain"), "node.pem", func() string { return string(pki.EncodeCertificatesPEM(item.Node)) }))
	} else {
		body.Add(s.copyAndExport(s.T("action.copy"), s.T("ca.chain"), "grant.pem", func() string { return string(pki.EncodeCertificatesPEM(item.Grant)) }))
	}
	canReissue := s.CAs[cmp.Or(r.GrantID, r.IdentityID)].CanSign(time.Now())
	if r.IdentityID != "" && r.GrantID != "" {
		canReissue = canReissue && len(s.identitySigners(s.CAs[r.GrantID])) > 0
	}
	if canReissue && s.Latest(r) == r.ID() {
		body.Add(action(s.T("ca.reissue"), theme.ViewRefreshIcon(), func() {
			next := r
			next.Previous = r.ID()
			s.memberForm(issuer.Request{Record: next, Approved: r.Member.ID}, true)
		}))
	}
	s.openPage(s.T("ca.history"), body, false)
}

func (s *signing) localRecord(r issuer.Record) *profile.Record {
	if s.Latest(r) != r.ID() {
		return nil
	}
	for i := range s.records {
		local := &s.records[i]
		if len(local.CSR) > 0 {
			if local.RequestFingerprint() == r.Member.ID.String() {
				return local
			}
			continue
		}
		if r.Previous != "" && local.Info.Member.ID == r.Member.ID && local.Info.Cluster == r.ClusterID {
			chain, err := pki.ParseCertificatesPEM(local.Profile.Grant)
			if err == nil && !chain[0].Equal(r.Grant) {
				return local
			}
		}
	}
	return nil
}

func (s *signing) offerImport(r issuer.Record, update bool) {
	local := s.localRecord(r)
	if local == nil || s.busy {
		return
	}
	s.setBusy(true)
	go func() {
		signed := r.Inspection(s.Vault).Profile(len(local.CSR) == 0 && !update)
		var next profile.Record
		var err error
		if update {
			next, err = local.UpdateProfile(context.Background(), signed)
		} else {
			next, err = profile.ImportProfile(context.Background(), signed, local)
		}
		fyne.Do(func() {
			s.setBusy(false)
			if err != nil {
				s.details(s.T("import.failed"), bodyText(s.Explain(err)))
				return
			}
			s.confirmImport(next, local, update)
		})
	}()
}
