package ui

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"io"
	"net/netip"
	"slices"
	"strings"
	"time"

	"gopkg.d7z.net/waysplice/client/internal/issuer"
	"gopkg.d7z.net/waysplice/client/internal/profile"
	"gopkg.d7z.net/waysplice/internal/limits"
	"gopkg.d7z.net/waysplice/pki"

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

type issuanceKind uint8

const (
	signMember issuanceKind = iota
	signIdentity
	signGrant
)

type issuanceDraft struct {
	issuer.Request
	kind         issuanceKind
	requestID    string
	templateName string
	origin       *page
}

func (s *signing) identitySigners(root string) []string {
	now := time.Now()
	var ids []string
	for _, id := range s.order {
		if a := s.CAs[id]; a.Role == issuer.Identity && a.RootID() == root && a.CanSign(now) {
			ids = append(ids, id)
		}
	}
	if s.CAs[root].CanSign(now) {
		ids = append(ids, root)
	}
	return ids
}

func (s *signing) identityLabel(id string) string {
	a := s.CAs[id]
	if a.Role == issuer.Root {
		return s.caLabel(a, false) + " · " + s.T("ca.direct")
	}
	return s.caLabel(a, true)
}

func (s *signing) chooseCSR(title string, use func(*x509.CertificateRequest)) {
	chooseInput(s.client, inputPrompt{title: s.T(title)}, func(r io.Reader) (*x509.CertificateRequest, error) {
		data, err := limits.CertificateFile.Read(r)
		if err != nil {
			return nil, err
		}
		return issuer.ParseCSR(data)
	}, func(csr *x509.CertificateRequest) error {
		use(csr)
		return nil
	})
}

func (s *signing) requests(a issuer.Authority, kind issuanceKind, template string) {
	s.withRequests(func() { s.chooseRequest(a, kind, template) })
}

func (s *signing) withRequests(show func()) {
	if s.busy {
		return
	}
	if !s.signingOnly {
		show()
		return
	}
	var loadErr error
	readInput(s.client, "network.loadFailed", func() ([]profile.Record, error) {
		records, err := s.store.LoadRequests(context.Background())
		loadErr = err
		return records, nil
	}, func(records []profile.Record) error {
		s.records = records
		show()
		return loadErr
	})
}

func (s *signing) chooseRequest(a issuer.Authority, kind issuanceKind, template string) {
	base := issuanceDraft{kind: kind, origin: s.page}
	title := "ca.chooseRequest"
	switch kind {
	case signIdentity:
		base.IdentityID = a.ID()
		title = "ca.nodeOnly"
	case signMember, signGrant:
		base.ClusterID, base.GrantID = a.ClusterID, a.ID()
		cluster := s.CAs[a.ClusterID]
		base.templateName = cmp.Or(template, cluster.DefaultTemplate)
		base.Config = cluster.Templates[base.templateName]
		if kind == signGrant {
			title = "ca.grantOnly"
		}
	}
	start := func(csr *x509.CertificateRequest, name, requestID string) {
		draft := base
		draft.requestID = requestID
		draft.Name = cmp.Or(name, csr.Subject.CommonName)
		draft.CSR = csr.Raw
		draft.Approved = sha256.Sum256(csr.RawSubjectPublicKeyInfo)
		draft.Member.ID = draft.Approved
		if current := s.Latest(draft.Record); len(current.CSR) > 0 {
			s.openRecord(current)
			return
		}
		s.memberForm(draft)
	}
	body := container.NewVBox(wrappedHeading(s.caLabel(a, true)))
	body.Add(action(s.T("ca.csr"), theme.FolderOpenIcon(), func() {
		s.chooseCSR("ca.csr", func(csr *x509.CertificateRequest) { start(csr, "", "") })
	}))
	pending := container.NewVBox()
	addPending := func(rec profile.Record, open bool) {
		if len(pending.Objects) == 0 {
			pending.Add(bodyText(s.T("request.pending")))
		}
		csr, err := issuer.ParseCSR(rec.CSR)
		use := func() {
			if err != nil {
				s.details(s.T("import.failed"), bodyText(s.Explain(err)))
				return
			}
			start(csr, rec.Name, rec.ID)
		}
		label := s.Explain(err)
		if err == nil {
			label = certificateAlgorithms(csr.PublicKey, csr.PublicKeyAlgorithm, csr.SignatureAlgorithm)
		}
		row := newRowButton(rec.Name, theme.DocumentIcon(), use)
		pending.Add(row.withLabel(bodyText(label)))
		if open {
			use()
		}
	}
	if kind == signMember {
		body.Add(action(s.T("ca.requestLocal"), theme.AccountIcon(), func() {
			s.requestForm(func(rec profile.Record) {
				s.records = append(s.records, rec)
				s.sortRecords()
				s.homeDirty = !s.signingOnly
				s.setBusy(false)
				addPending(rec, true)
			})
		}))
	}
	for _, rec := range s.records {
		if len(rec.CSR) > 0 {
			addPending(rec, false)
		}
	}
	body.Add(pending)
	s.openPage(s.T(title), body, false)
}

type memberGrantFields struct {
	topologyRead  *widget.Check
	v4, v6        *formEntry
	routes, vips  *valueList
	groups        func() []string
	initialGroups []string
	controls      []fyne.CanvasObject
}

func (s *signing) addGrantFields(body *fyne.Container, req *issuer.Record) *memberGrantFields {
	v4, v6 := newFormEntry(), newFormEntry()
	routes := s.valueField("CIDR", addressStrings(req.Member.RoutedPrefixes), normalizePrefix)
	vips := s.valueField("IPv4 / IPv6", addressStrings(req.Member.AnycastIPs), normalizeIP)
	topologyRead := widget.NewCheck(s.T("topology.allow"), nil)
	topologyRead.SetChecked(req.Member.TopologyRead)
	f := &memberGrantFields{
		v4: v4, v6: v6, routes: routes, vips: vips, topologyRead: topologyRead,
		controls: []fyne.CanvasObject{v4, v6, routes, vips, topologyRead},
	}
	groupFields := container.NewVBox()
	loadGrant := func(id string) {
		a := s.CAs[id]
		if a.Role == issuer.Cluster {
			topologyRead.Show()
		} else {
			topologyRead.SetChecked(false)
			topologyRead.Hide()
		}
		req.GrantID = id
		pair := req.Member.Addresses
		if req.Previous == "" {
			pair = s.Suggest(a)
		} else {
			v4.Disable()
			v6.Disable()
		}
		v4.SetText("")
		v6.SetText("")
		if pair.IPv4.IsValid() {
			v4.SetText(pair.IPv4.String())
		}
		if pair.IPv6.IsValid() {
			v6.SetText(pair.IPv6.String())
		}
		selected := req.Member.Groups
		if f.groups != nil {
			selected = f.groups()
		}
		groupFields.RemoveAll()
		_, f.groups = s.grantGroups(groupFields, a, selected)
	}
	loadGrant(req.GrantID)
	f.initialGroups = slices.Clone(f.groups())
	grants := s.grantSigners(req.ClusterID)
	if req.Previous == "" && len(grants) > 1 {
		grant := widget.NewSelect(s.caLabels(grants), nil)
		grant.SetSelectedIndex(slices.Index(grants, req.GrantID))
		grant.OnChanged = func(string) {
			if i := grant.SelectedIndex(); i >= 0 && grants[i] != req.GrantID {
				loadGrant(grants[i])
			}
		}
		body.Add(bodyText(s.T("ca.grant")))
		body.Add(grant)
		f.controls = append(f.controls, grant)
	} else {
		body.Add(kvRow(s.T("ca.grant"), bodyText(s.caLabel(s.CAs[req.GrantID], true))))
	}
	body.Add(container.New(&actionLayout{equal: true}, container.NewVBox(bodyText("IPv4"), v4), container.NewVBox(bodyText("IPv6"), v6)))
	body.Add(groupFields)
	body.Add(topologyRead)
	permissions := container.NewVBox(bodyText(s.T("identity.prefixes")), routes.Container, bodyText(s.T("identity.allowedVIP")), vips.Container, bodyText(s.T("ca.permissionHint")))
	body.Add(widget.NewAccordion(widget.NewAccordionItem(s.T("ca.permissions"), permissions)))
	return f
}

func (f *memberGrantFields) apply(member *pki.Identity) error {
	var err error
	if member.Addresses, err = memberAddresses(f.v4, f.v6); err != nil {
		return err
	}
	if member.RoutedPrefixes, err = parseValues(f.routes, netip.ParsePrefix); err != nil {
		return err
	}
	member.AnycastIPs, err = parseValues(f.vips, netip.ParseAddr)
	member.Groups = f.groups()
	member.TopologyRead = f.topologyRead.Checked
	return err
}

func (s *signing) memberForm(req issuanceDraft) {
	name := entryWithText(req.Name)
	name.SetPlaceHolder(s.T("ca.name"))
	years := entryWithText("1")
	body := container.NewVBox()
	title := "ca.memberForm"
	if req.Previous != "" {
		title = "ca.reissue"
	} else if req.kind == signIdentity {
		title = "ca.nodeOnly"
	} else if req.kind == signGrant {
		title = "ca.grantOnly"
	}
	cluster := s.CAs[req.ClusterID]
	if req.GrantID != "" {
		req.Member.Network = cluster.Plan().Network()
		body.Add(wrappedHeading(s.caLabel(cluster, false) + " · " + req.Member.Network))
	}
	body.Add(bodyText(s.T("ca.name")))
	body.Add(name)
	watch := []fyne.CanvasObject{name, years}
	var identity *widget.Select
	var ids []string
	if req.kind == signMember {
		root := cluster.RootID()
		ids = s.identitySigners(root)
		labels := make([]string, len(ids))
		for i, id := range ids {
			labels[i] = s.identityLabel(id)
		}
		identity = widget.NewSelect(labels, nil)
		identity.PlaceHolder = s.T("ca.chooseIdentity")
		// Changing the identity issuer on reissue requires explicit selection.
		index := slices.Index(ids, req.IdentityID)
		if req.Previous == "" && (len(ids) == 1 || len(ids) == 2 && ids[1] == root) {
			index = 0
		}
		if index >= 0 {
			identity.SetSelectedIndex(index)
		}
		body.Add(bodyText(s.T("ca.identitySigner")))
		body.Add(identity)
		watch = append(watch, identity)
	} else if req.IdentityID != "" {
		body.Add(kvRow(s.T("ca.identitySigner"), bodyText(s.caLabel(s.CAs[req.IdentityID], true))))
	}
	var grant *memberGrantFields
	if req.GrantID != "" {
		grant = s.addGrantFields(body, &req.Record)
		watch = append(watch, grant.controls...)
	}
	body.Add(bodyText(s.T("ca.years")))
	body.Add(years)
	e := s.edit(s.T(title), body)
	e.watch(watch...)
	dirty := e.dirty
	initial := req.Config
	e.dirty = func() bool {
		return dirty() || !bytes.Equal(initial, req.Config) || grant != nil && !slices.Equal(grant.initialGroups, grant.groups())
	}
	read := func() bool {
		if identity != nil {
			i := identity.SelectedIndex()
			if i < 0 {
				e.fail(s.T("ca.chooseIdentity"))
				return false
			}
			req.IdentityID = ids[i]
		}
		now := time.Now().UTC().Truncate(time.Second)
		for _, id := range []string{req.IdentityID, req.GrantID} {
			if id != "" && !s.CAs[id].CanSign(now) {
				e.fail(s.T("ca.unavailable"))
				return false
			}
		}
		expires, ok := certificateExpiry(now, years)
		if !ok {
			e.fail(s.T("ca.invalidTerm"))
			return false
		}
		req.Expires = expires
		req.Name = strings.TrimSpace(name.Text)
		if grant != nil {
			if err := grant.apply(&req.Member); err != nil {
				e.fail(s.Explain(err))
				return false
			}
		}
		e.message.Hide()
		return true
	}
	var editDeployment func()
	if grant != nil {
		editDeployment = s.deploymentPicker(body, cluster, &req, read)
	}
	e.submit.SetText(s.T("ca.review"))
	e.submit.OnTapped = func() {
		if !read() {
			return
		}
		if req.templateName != "" && len(req.Config) == 0 {
			editDeployment()
			return
		}
		r, _, err := s.Prepare(req.Request)
		if _, ok := errors.AsType[*issuer.DeploymentError](err); ok && editDeployment != nil {
			editDeployment()
			return
		}
		if err != nil {
			e.fail(s.Explain(err))
			return
		}
		review := req
		review.Record = r
		s.review(review)
	}
}

func (s *signing) memberSummary(r issuer.Record) *fyne.Container {
	body := container.NewVBox(wrappedHeading(r.Name))
	if r.IdentityID != "" {
		body.Add(kvRow(s.T("ca.identitySigner"), bodyText(s.identityLabel(r.IdentityID))))
	}
	if r.GrantID != "" {
		body.Add(kvRow(s.T("network.title"), bodyText(s.CAs[r.ClusterID].Plan().Network())))
		body.Add(kvRow(s.T("ca.grant"), bodyText(s.caLabel(s.CAs[r.GrantID], true))))
		body.Add(kvRow("IPv4", monoText(r.Member.IPv4.String())))
		body.Add(kvRow("IPv6", monoText(r.Member.IPv6.String())))
		if r.Member.TopologyRead {
			body.Add(bodyText(s.T("topology.allow")))
		}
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
	if r.Node != nil || r.Grant != nil {
		body.Add(kvRow(s.T("ca.issued"), bodyText(r.Issued.Local().Format(time.DateTime))))
	}
	if !r.Expires.IsZero() {
		body.Add(kvRow(s.T("ca.expires"), bodyText(r.Expires.Local().Format(time.DateTime))))
	}
	return body
}

func (s *signing) review(req issuanceDraft) {
	body := s.memberSummary(req.Record)
	if req.Previous != "" {
		previous := s.Latest(req.Record)
		diff := container.NewVBox()
		s.appendChange(diff, "ca.name", previous.Name, req.Name)
		s.appendGrantChanges(diff, previous.Member, req.Member)
		s.appendChange(diff, "ca.expires", previous.Expires.Local().Format(time.DateTime), req.Expires.Local().Format(time.DateTime))
		if previous.IdentityID != req.IdentityID {
			s.appendChange(diff, "ca.identitySigner", s.identityLabel(previous.IdentityID), s.identityLabel(req.IdentityID))
		}
		if !bytes.Equal(previous.Config, req.Config) {
			diff.Add(bodyText(s.T("ca.deploymentChanged")))
		}
		if len(diff.Objects) > 0 {
			body.Add(wrappedHeading(s.T("ca.changes")))
			body.Add(card(panel, diff))
		}
	}
	if len(req.Config) > 0 {
		body.Add(widget.NewAccordion(widget.NewAccordionItem(s.T("ca.deployment"), s.deployment(req.Record))))
	}
	var checked *widget.Check
	if req.requestID == "" && req.Previous == "" {
		body.Add(s.fingerprint("SPKI", req.Approved.String()))
		checked = widget.NewCheck(s.T("ca.checked"), nil)
		body.Add(checked)
	}
	label, id := "ca.identityPassword", req.IdentityID
	if req.kind == signGrant {
		label, id = "ca.grantPassword", req.GrantID
	}
	password := secretField(s.T("ca.password"))
	body.Add(bodyText(s.T(label) + " · " + s.caLabel(s.CAs[id], false)))
	body.Add(password)
	var grantPassword *formEntry
	if req.kind == signMember {
		grantPassword = secretField(s.T("ca.different"))
		body.Add(bodyText(s.T("ca.grantPassword") + " · " + s.caLabel(s.CAs[req.GrantID], false)))
		body.Add(grantPassword)
	}
	var guide *widget.Button
	if !s.mobile {
		guide = s.cliButton(func() { s.memberCLI(req) })
		body.Add(guide)
	}
	e := s.edit(s.T("ca.review"), body)
	e.submit.SetText(s.T("ca.issue"))
	if checked != nil {
		e.submit.Disable()
		if guide != nil {
			guide.Disable()
		}
		checked.OnChanged = func(yes bool) {
			if yes {
				e.submit.Enable()
				if guide != nil {
					guide.Enable()
				}
			} else {
				e.submit.Disable()
				if guide != nil {
					guide.Disable()
				}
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
		s.commit(req.origin, func(v *issuer.Vault) error {
			var err error
			result, err = v.Issue(req.Request, identity, grant)
			return err
		}, func() {
			s.openPage(s.T("ca.complete"), s.delivery(result, req.requestID), false)
		})
	}
}
