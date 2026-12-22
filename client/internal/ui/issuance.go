package ui

import (
	"bytes"
	"cmp"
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
	case r.Previous != "":
		return s.T("ca.reissue")
	case r.Combined():
		return s.T("ca.enroll")
	case r.GrantID != "":
		return s.T("ca.grantOnly")
	default:
		return s.T("ca.nodeOnly")
	}
}

func (s *signing) identityOptions(r issuer.Record) ([]string, int) {
	if r.GrantID == "" {
		return nil, -1
	}
	now, root := time.Now(), s.CAs[r.GrantID].RootID()
	var ids []string
	for _, id := range s.order {
		if a := s.CAs[id]; a.Role == issuer.Identity && a.RootID() == root && a.CanSign(now) {
			ids = append(ids, id)
		}
	}
	identities := len(ids)
	if s.CAs[root].CanSign(now) {
		ids = append(ids, root)
	}
	selected := slices.Index(ids, r.IdentityID)
	// Changing the identity issuer on reissue requires an explicit choice.
	if selected < 0 && r.Previous == "" && (identities == 1 || len(ids) == 1) {
		selected = 0
	}
	return ids, selected
}

func (s *signing) bindIdentityPicker(picker *widget.Select, r *issuer.Record, changed func()) {
	signers, selected := s.identityOptions(*r)
	picker.PlaceHolder = s.T("ca.chooseIdentity")
	picker.SetOptions(s.caLabels(signers))
	picker.OnChanged = func(string) {
		r.IdentityID = ""
		if i := picker.SelectedIndex(); i >= 0 {
			r.IdentityID = signers[i]
		}
		if changed != nil {
			changed()
		}
	}
	if len(signers) == 0 {
		picker.Disable()
	} else {
		picker.Enable()
	}
	if selected < 0 {
		picker.ClearSelected()
	} else {
		picker.SetSelectedIndex(selected)
	}
}

func (s *signing) addMember(grants []string) {
	grant := widget.NewSelect(s.caLabels(grants), nil)
	grant.PlaceHolder = s.T("ca.chooseGrant")
	identity := widget.NewSelect(nil, nil)
	identity.PlaceHolder = s.T("ca.chooseIdentity")
	identity.Disable()
	info, sources := container.NewVBox(), container.NewVBox()
	body := container.NewVBox(bodyText(s.T("ca.grant")), grant, info,
		bodyText(s.T("ca.identitySigner")), identity, sources)

	var selected issuer.Record
	grant.OnChanged = func(string) {
		info.RemoveAll()
		if i := grant.SelectedIndex(); i >= 0 {
			a := s.CAs[grants[i]]
			cluster := s.CAs[a.ClusterID]
			selected.GrantID, selected.ClusterID, selected.Config = grants[i], a.ClusterID, cluster.Config
			info.Add(kvRow(s.T("network.title"), bodyText(cluster.Plan().Network())))
			info.Add(kvRow(s.T("ca.root"), bodyText(s.caLabel(s.CAs[a.RootID()], false))))
		} else {
			selected = issuer.Record{}
		}
		s.bindIdentityPicker(identity, &selected, func() {
			sources.RemoveAll()
			if selected.IdentityID != "" {
				sources.Add(s.requestSources(selected))
			} else if identity.Disabled() && selected.GrantID != "" {
				sources.Add(bodyText(s.T("ca.missing")))
			}
		})
	}
	if len(grants) == 1 {
		grant.SetSelectedIndex(0)
	}
	s.openPage(s.T("ca.enroll"), body, false)
}

func (s *signing) requestSources(base issuer.Record) *fyne.Container {
	start := func(data []byte, name string, local bool) error {
		csr, err := issuer.ParseCSR(data)
		if err != nil {
			return err
		}
		r := base
		r.CSR = csr.Raw
		r.Name = cmp.Or(name, csr.Subject.CommonName)
		s.memberForm(issuer.Request{Record: r, Approved: sha256.Sum256(csr.RawSubjectPublicKeyInfo)}, local)
		return nil
	}
	body := container.NewVBox()
	useLocal := func(rec profile.Record) {
		if err := start(rec.CSR, rec.Name, true); err != nil {
			s.details(s.T("import.failed"), bodyText(s.Explain(err)))
		}
	}
	addPending := func(rec profile.Record) {
		body.Add(newRowButton(rec.Name, theme.DocumentIcon(), func() { useLocal(rec) }).withLabel(bodyText(s.T("request.pending"))))
	}
	if base.Combined() {
		body.Add(action(s.T("ca.requestLocal"), theme.AccountIcon(), func() {
			s.requestForm(func(rec profile.Record) {
				s.records = append(s.records, rec)
				s.sortRecords()
				s.homeDirty = true
				s.setBusy(false)
				addPending(rec)
				useLocal(rec)
			})
		}))
	}
	body.Add(action(s.T("ca.csr"), theme.FolderOpenIcon(), func() {
		chooseInput(s.client, inputPrompt{title: s.T("ca.csr")}, limits.CertificateFile.Read,
			func(data []byte) error { return start(data, "", false) })
	}))
	for _, rec := range s.records {
		if len(rec.CSR) != 0 {
			addPending(rec)
		}
	}
	return body
}

func (s *signing) memberForm(req issuer.Request, local bool) {
	name := entryWithText(req.Name)
	name.SetPlaceHolder(s.T("ca.name"))
	years := entryWithText("1")
	body := container.NewVBox(name, bodyText(s.T("ca.years")), years)
	cluster := s.CAs[req.ClusterID]
	var v4, v6 *formEntry
	combined := req.Combined()
	var routes, vips *valueList
	var groups func() []string
	watch := []fyne.CanvasObject{name, years}
	if combined && req.Previous != "" {
		picker := widget.NewSelect(nil, nil)
		s.bindIdentityPicker(picker, &req.Record, nil)
		body.Add(bodyText(s.T("ca.identitySigner")))
		body.Add(picker)
		watch = append(watch, picker)
	} else if req.IdentityID != "" {
		body.Add(kvRow(s.T("ca.identitySigner"), bodyText(s.caLabel(s.CAs[req.IdentityID], true))))
	}
	if req.GrantID != "" {
		a := s.CAs[req.GrantID]
		body.Add(kvRow(s.T("ca.grant"), bodyText(s.caLabel(a, true))))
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
		if combined && !s.CAs[req.IdentityID].CanSign(time.Now()) {
			e.fail(s.T("ca.chooseIdentity"))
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
	if combined {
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
	body := container.NewVBox(wrappedHeading(r.Name))
	if r.IdentityID != "" {
		a := s.CAs[r.IdentityID]
		body.Add(kvRow(s.T("ca.identitySigner"), bodyText(s.caLabel(a, true))))
	}
	if r.GrantID != "" {
		body.Add(kvRow(s.T("network.title"), bodyText(s.CAs[r.ClusterID].Plan().Network())))
		body.Add(kvRow(s.T("ca.grant"), bodyText(s.caLabel(s.CAs[r.GrantID], true))))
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
	if r.Combined() {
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
	var checked *widget.Check
	if !local {
		checked = widget.NewCheck(s.T("ca.checked"), nil)
		body.Add(checked)
	}
	label := "ca.identityPassword"
	if req.IdentityID == "" {
		label = "ca.grantPassword"
	}
	password := secretField(s.T(label))
	body.Add(password)
	var grantPassword *formEntry
	if req.Combined() {
		grantPassword = secretField(s.T("ca.grantPassword") + " · " + s.T("ca.different"))
		body.Add(grantPassword)
	}
	e := s.edit(s.T("ca.review"), body)
	e.submit.SetText(s.T("ca.issue"))
	if checked != nil {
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
		if checked != nil && !checked.Checked {
			return
		}
		identity, grant := password.Text, password.Text
		password.SetText("")
		if grantPassword != nil {
			grant = cmp.Or(grantPassword.Text, identity)
			grantPassword.SetText("")
		}
		var result issuer.Record
		s.commit(func(v *issuer.Vault) error {
			var err error
			result, err = v.Issue(req, identity, grant)
			return err
		}, func() {
			if !result.Combined() {
				s.authority(s.CAs[cmp.Or(result.GrantID, result.IdentityID)])
			}
			s.showRecord(result, local && result.Previous == "")
		})
	}
}

func (s *signing) showRecord(r issuer.Record, importLocal bool) {
	body := s.memberSummary(r)
	body.Add(kvRow(s.T("ca.issued"), bodyText(r.Issued.Local().Format(time.DateTime))))
	if len(r.CSR) == 0 {
		s.openPage(s.T("ca.reserved"), body, false)
		return
	}
	signer := s.CAs[cmp.Or(r.GrantID, r.IdentityID)]
	root := s.CAs[signer.RootID()]
	ids := container.NewVBox(s.fingerprint("SPKI", r.Member.ID.String()), s.fingerprint(s.T("identity.root"), root.ID()))
	if a, ok := s.CAs[r.ClusterID]; ok {
		ids.Add(s.fingerprint(s.T("identity.cluster"), a.ID()))
	}
	body.Add(widget.NewAccordion(widget.NewAccordionItem(s.T("identity.fingerprints"), ids)))
	item := r.Inspection(s.Vault)
	body.Add(action(s.T("action.details"), theme.InfoIcon(), func() { s.inspect(item) }))
	latest := s.Latest(r) == r.ID()
	canReissue := latest && signer.CanSign(time.Now())
	var enroll func()
	if r.Combined() {
		name := workspace.PortableName(r.Name)
		signed := item.Profile()
		replacement := service.Profile{Node: signed.Node, Grant: signed.Grant}
		if r.Previous != "" {
			body.Add(s.publicYAML(s.T("ca.replacement"), name+"-certs", replacement.ExportSigned))
		}
		body.Add(s.publicYAML(s.T("ca.signed"), name, signed.ExportSigned))
		var local *profile.Record
		if latest {
			local = s.localRecipient(r, signed)
			choices, _ := s.identityOptions(r)
			canReissue = canReissue && len(choices) > 0
		}
		if local != nil && len(local.CSR) > 0 {
			enroll = func() { s.previewImport(signed, local, false) }
			body.Add(action(s.T("request.import"), theme.LoginIcon(), enroll))
		} else if local != nil {
			body.Add(action(s.T("action.replace"), theme.LoginIcon(), func() { s.previewImport(replacement, local, false) }))
			body.Add(action(s.T("action.update"), theme.LoginIcon(), func() { s.previewImport(signed, local, true) }))
		}
	} else {
		filename, chain := "node.pem", item.Node
		if r.Grant != nil {
			filename, chain = "grant.pem", item.Grant
		}
		body.Add(heading(filename))
		body.Add(s.copyAndExport(s.T("action.copy"), s.T("ca.chain"), filename, func() string {
			return string(pki.EncodeCertificatesPEM(chain))
		}))
		if r.Node != nil {
			body.Add(heading("root.pem"))
			body.Add(s.copyAndExport(s.T("action.copy"), s.T("action.save"), "root.pem", func() string {
				return string(pki.EncodeCertificatesPEM(root.Chain))
			}))
		} else {
			cluster := s.CAs[r.ClusterID]
			body.Add(s.publicYAML(s.T("ca.template"), "node", func() ([]byte, error) {
				p := service.Profile{Config: cluster.Config}
				if _, err := service.InspectTemplate(&p, cluster.Plan(), r.Member); err != nil {
					return nil, err
				}
				return p.ExportTemplate(nil)
			}))
		}
	}
	if canReissue {
		body.Add(action(s.T("ca.reissue"), theme.ViewRefreshIcon(), func() {
			next := r
			next.Previous = r.ID()
			s.memberForm(issuer.Request{Record: next, Approved: r.Member.ID}, true)
		}))
	}
	s.openPage(s.T("ca.history"), body, false)
	if importLocal && enroll != nil {
		enroll()
	}
}

func (s *signing) localRecipient(r issuer.Record, signed service.Profile) *profile.Record {
	for i := range s.records {
		local := &s.records[i]
		if len(local.CSR) > 0 {
			if local.RequestFingerprint() == r.Member.ID.String() {
				return local
			}
			continue
		}
		if r.Previous != "" && local.Info.Member.ID == r.Member.ID && local.Info.Cluster == r.ClusterID &&
			!profile.SameChains(local.Profile, signed) {
			return local
		}
	}
	return nil
}
