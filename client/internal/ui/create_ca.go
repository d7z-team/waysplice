package ui

import (
	"crypto/sha256"
	"crypto/x509"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"gopkg.d7z.net/waysplice/client/internal/i18n"
	"gopkg.d7z.net/waysplice/client/internal/issuer"
	"gopkg.d7z.net/waysplice/client/internal/profile"
	"gopkg.d7z.net/waysplice/pki"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
)

func (s *signing) revocationFields(a issuer.Authority) (*valueList, *valueList, *fyne.Container) {
	normalize := func(raw string) (string, error) {
		if !pki.ValidRevocationURL(raw) {
			return "", fmt.Errorf("invalid CRL/OCSP URL: %s", raw)
		}
		return raw, nil
	}
	crl := s.valueField("https://…", a.CRL, normalize)
	ocsp := s.valueField("https://…", a.OCSP, normalize)
	crl.keepCommas, ocsp.keepCommas = true, true
	return crl, ocsp, container.NewVBox(bodyText(s.T("ca.endpoints")), widget.NewLabel("CRL"), crl.Container, widget.NewLabel("OCSP"), ocsp.Container)
}

func (s *signing) grantGroups(body *fyne.Container, a issuer.Authority, initial []string) (fyne.CanvasObject, func() []string) {
	if a.Role == issuer.Site {
		allowed := a.Scope().Groups
		choices := widget.NewCheckGroup(allowed, nil)
		choices.SetSelected(slices.DeleteFunc(slices.Clone(initial), func(group string) bool { return !slices.Contains(allowed, group) }))
		if len(allowed) > 0 {
			body.Add(bodyText(s.T("identity.groups")))
			body.Add(choices)
		}
		return choices, func() []string { return choices.Selected }
	}
	var known []string
	for _, old := range s.History {
		if old.ClusterID == a.ClusterID {
			known = append(known, old.Member.Groups...)
		}
	}
	body.Add(bodyText(s.T("identity.groups")))
	suggestions, list := s.ruleGroups(profile.Record{}, initial, known...)
	body.Add(suggestions)
	body.Add(list.Container)
	return list, list.values
}

type delegationFields struct {
	network, v4, v6 *formEntry
	routes, pools   *valueList
	groups          func() []string
}

func (s *signing) addDelegationFields(parent issuer.Authority, name *formEntry, fields, options *fyne.Container) (delegationFields, []fyne.CanvasObject) {
	var delegation delegationFields
	var watch []fyne.CanvasObject
	mesh, v4, v6 := newFormEntry(), newFormEntry(), newFormEntry()
	v4.SetPlaceHolder("IPv4 / CIDR")
	v6.SetPlaceHolder("IPv6 / CIDR")
	if parent.ClusterID != "" {
		mesh.SetText(parent.Plan().Network())
		fields.Add(kvRow(s.T("ca.parent"), monoText(addressLines(parent.Ranges()))))
		control, values := s.grantGroups(options, parent, nil)
		delegation.groups = values
		watch = append(watch, control)
	} else {
		a, b := issuer.SuggestPrefixes()
		v4.SetText(a.String())
		v6.SetText(b.String())
		raw := b.Addr().As16()
		fallback := fmt.Sprintf("mesh-%x", raw[1:6])
		suggestion := fallback
		mesh.SetText(suggestion)
		name.OnChanged = func(text string) {
			id := strings.ToLower(strings.TrimSpace(text))
			if !pki.ValidName(id) {
				id = fallback
			}
			if mesh.Text == suggestion || mesh.Text == "" {
				mesh.SetText(id)
			}
			suggestion = id
		}
		fields.Add(bodyText(s.T("ca.networkID")))
		fields.Add(mesh)
	}
	fields.Add(container.New(&actionLayout{equal: true}, container.NewVBox(bodyText(s.T("ca.prefixes")+" · IPv4"), v4), container.NewVBox(bodyText(s.T("ca.prefixes")+" · IPv6"), v6)))
	routes := s.valueField("CIDR", nil, normalizePrefix)
	pools := s.valueField("CIDR", nil, normalizePrefix)
	routeLabel := "ca.routeScope"
	if parent.ClusterID != "" {
		routeLabel = "ca.delegation"
	}
	options.Add(bodyText(s.T(routeLabel)))
	options.Add(routes.Container)
	options.Add(bodyText(s.T("ca.pools")))
	options.Add(pools.Container)
	delegation.network, delegation.v4, delegation.v6 = mesh, v4, v6
	delegation.routes, delegation.pools = routes, pools
	return delegation, append(watch, v4, v6, mesh, routes, pools)
}

func (f delegationFields) apply(cfg *pki.CAProfile, cluster bool) error {
	scope := &pki.Scope{Network: strings.TrimSpace(f.network.Text), Cluster: cluster}
	if !pki.ValidName(scope.Network) {
		return i18n.Problem{Code: "ca.networkID"}
	}
	for _, entry := range []*formEntry{f.v4, f.v6} {
		p, err := netip.ParsePrefix(strings.TrimSpace(entry.Text))
		if err != nil || p != p.Masked() || p.Addr().Is4() != (entry == f.v4) {
			return i18n.Problem{Code: "error.prefix"}
		}
		cfg.PermittedIPs = append(cfg.PermittedIPs, p)
	}
	var err error
	if scope.RoutedPrefixes, err = parseValues(f.routes, netip.ParsePrefix); err != nil {
		return err
	}
	if scope.AnycastPools, err = parseValues(f.pools, netip.ParsePrefix); err != nil {
		return err
	}
	if f.groups != nil {
		scope.Groups = f.groups()
	}
	cfg.Scope = scope
	return nil
}

func certificateExpiry(now time.Time, years *formEntry) (time.Time, bool) {
	duration, err := strconv.Atoi(strings.TrimSpace(years.Text))
	if err != nil || duration < 1 || duration > 999 {
		return time.Time{}, false
	}
	return now.AddDate(duration, 0, 0), true
}

type caFields struct {
	name, pass, years, depth *formEntry
	algorithm                *widget.Select
	crl, ocsp                *valueList
	csr                      *x509.CertificateRequest
	checked                  *widget.Check
	controls                 []fyne.CanvasObject
}

func (s *signing) addCAFields(body *fyne.Container, role issuer.Role, depth int, shared bool) *caFields {
	label := s.T("ca." + string(role))
	years := "5"
	if role == issuer.Root {
		years = "10"
	}
	f := &caFields{
		name: newFormEntry(), pass: secretField(s.T("ca.newPass")),
		years: entryWithText(years), depth: entryWithText(strconv.Itoa(depth)),
		algorithm: s.algorithmField("ml-dsa-87"),
	}
	f.name.SetPlaceHolder(s.T("ca.name"))
	if shared {
		f.pass.SetPlaceHolder(s.T("ca.sharedPass"))
	}
	localKey := container.NewVBox(bodyText(label+" · "+s.T("ca.newPass")), f.pass)
	body.Add(bodyText(label + " · " + s.T("ca.name")))
	body.Add(f.name)
	body.Add(localKey)
	algorithm := container.NewVBox(bodyText(s.T("request.algorithm")), f.algorithm)
	options := container.NewVBox()
	body.Add(widget.NewAccordion(widget.NewAccordionItem(label+" · "+s.T("ca.advanced"), options)))
	if role != issuer.Root {
		request := container.NewVBox()
		request.Hide()
		body.Add(request)
		f.checked = widget.NewCheck(s.T("ca.checked"), nil)
		var choose *widget.Button
		local := action(s.T("ca.local"), theme.AccountIcon(), func() {
			f.csr = nil
			f.checked.SetChecked(false)
			request.Hide()
			choose.Show()
			localKey.Show()
			algorithm.Show()
		})
		choose = action(s.T("ca.external"), theme.FolderOpenIcon(), func() {
			s.chooseCSR("ca.external", func(csr *x509.CertificateRequest) {
				f.csr = csr
				f.checked.SetChecked(false)
				f.pass.SetText("")
				localKey.Hide()
				algorithm.Hide()
				choose.Hide()
				request.Objects = []fyne.CanvasObject{
					bodyText(s.T("ca.external")),
					bodyText(certificateAlgorithms(csr.PublicKey, csr.PublicKeyAlgorithm, csr.SignatureAlgorithm)),
					s.publicKeyFingerprint(csr.RawSubjectPublicKeyInfo), f.checked, local,
				}
				request.Show()
				request.Refresh()
			})
		})
		options.Add(choose)
	}
	crl, ocsp, endpoints := s.revocationFields(issuer.Authority{})
	f.crl, f.ocsp = crl, ocsp
	options.Add(algorithm)
	options.Add(bodyText(s.T("ca.years")))
	options.Add(f.years)
	options.Add(bodyText(s.T("ca.depth")))
	options.Add(f.depth)
	options.Add(widget.NewAccordion(widget.NewAccordionItem("CRL / OCSP", endpoints)))
	f.controls = []fyne.CanvasObject{f.name, f.pass, f.years, f.depth, f.algorithm, crl, ocsp}
	return f
}

func (f *caFields) request(now time.Time) (issuer.CARequest, error) {
	if f.csr != nil && !f.checked.Checked {
		return issuer.CARequest{}, i18n.Problem{Code: "ca.checked"}
	}
	expires, ok := certificateExpiry(now, f.years)
	depth, err := strconv.Atoi(strings.TrimSpace(f.depth.Text))
	if !ok || err != nil || depth < -1 || depth > 999 {
		return issuer.CARequest{}, i18n.Problem{Code: "ca.invalidTerm"}
	}
	req := issuer.CARequest{
		Name: strings.TrimSpace(f.name.Text), CRL: f.crl.values(), OCSP: f.ocsp.values(),
		Profile: pki.CAProfile{NotBefore: now, NotAfter: expires, MaxPathLen: depth},
	}
	if f.csr != nil {
		req.CSR = f.csr.Raw
		req.Approved = sha256.Sum256(f.csr.RawSubjectPublicKeyInfo)
	} else {
		req.Algorithm, req.Password = algorithms[f.algorithm.SelectedIndex()].id, f.pass.Text
	}
	return req, nil
}

func (s *signing) newCluster() {
	choices := container.NewVBox()
	now := time.Now()
	for _, id := range s.children[""] {
		a := s.CAs[id]
		if !a.CanSign(now) || a.RemainingDepth() == 0 {
			continue
		}
		newRowButton(s.caLabel(a, false), theme.HomeIcon(), func() { s.createCA(a, issuer.Cluster) }).addSummaryTo(choices, s.caStatus(a))
	}
	if len(choices.Objects) == 0 {
		s.createCA(issuer.Authority{}, issuer.Cluster)
		return
	}
	choices.Add(action(s.T("ca.newRoot"), theme.ContentAddIcon(), func() { s.createCA(issuer.Authority{}, issuer.Cluster) }))
	s.openPage(s.T("ca.parent"), choices, false)
}

func (s *signing) createCA(parent issuer.Authority, role issuer.Role) {
	body := container.NewVBox()
	title := s.T("ca.child", s.T("ca."+string(role)))
	depth := 0
	var unlock *formEntry
	var root *caFields
	var watch []fyne.CanvasObject
	if role == issuer.Root {
		title = s.T("ca.newRoot")
		depth = 2
	} else if role == issuer.Cluster && parent.RemainingDepth() != 1 {
		depth = 1
	}
	if role == issuer.Cluster && len(parent.Chain) == 0 {
		root = s.addCAFields(body, issuer.Root, 2, false)
		watch = append(watch, root.controls...)
	} else if role != issuer.Root {
		unlock = secretField(s.T("ca.parentPass"))
		body.Add(bodyText(s.T("ca.parentPass") + " · " + s.caLabel(parent, true)))
		body.Add(unlock)
		watch = append(watch, unlock)
	}
	fields := s.addCAFields(body, role, depth, root != nil)
	watch = append(watch, fields.controls...)
	var delegation delegationFields
	if role == issuer.Cluster || role == issuer.Site {
		options := container.NewVBox()
		var controls []fyne.CanvasObject
		delegation, controls = s.addDelegationFields(parent, fields.name, body, options)
		watch = append(watch, controls...)
		body.Add(widget.NewAccordion(widget.NewAccordionItem(s.T("ca.scope"), options)))
	}
	e := s.edit(title, body)
	e.watch(watch...)
	changed := e.dirty
	e.dirty = func() bool { return fields.csr != nil || changed() }
	e.submit.SetText(s.T("action.create"))
	if root != nil {
		e.submit.SetText(s.T("ca.createBoth"))
	}
	submit := func(guide bool) {
		now := time.Now().UTC().Truncate(time.Second)
		req, err := fields.request(now)
		if err != nil {
			e.fail(s.Explain(err))
			return
		}
		if role == issuer.Cluster || role == issuer.Site {
			if err = delegation.apply(&req.Profile, role == issuer.Cluster); err != nil {
				e.fail(s.Explain(err))
				return
			}
		}
		if guide {
			s.childCLI(parent, req)
			return
		}
		var parentPass string
		var rootRequest issuer.CARequest
		if root != nil {
			rootRequest, err = root.request(now)
			if err != nil {
				e.fail(s.Explain(err))
				return
			}
			if req.Password == "" && len(req.CSR) == 0 {
				req.Password = rootRequest.Password
			}
			root.pass.SetText("")
		} else if unlock != nil {
			parentPass = unlock.Text
			unlock.SetText("")
		}
		fields.pass.SetText("")
		var created issuer.Authority
		s.commit(e.parent, func(v *issuer.Vault) error {
			var issueErr error
			switch {
			case root != nil:
				created, issueErr = v.CreateRoot(rootRequest, &req)
			case role == issuer.Root:
				created, issueErr = v.CreateRoot(req, nil)
			default:
				current := v.CAs[parent.ID()]
				if !current.CanSign(time.Now()) {
					return i18n.Problem{Code: "ca.unavailable"}
				}
				signer, err := current.Unlock(parentPass)
				if err != nil {
					return err
				}
				created, issueErr = v.CreateChild(signer, req)
			}
			return issueErr
		}, func() {
			if role == issuer.Cluster && len(req.CSR) == 0 {
				s.selectCluster(created.ID())
				return
			}
			s.authority(created)
		})
	}

	e.submit.OnTapped = func() { submit(false) }
	if !s.mobile && unlock != nil {
		guide := s.cliButton(func() { submit(true) })
		guide.Hide()
		fields.checked.OnChanged = func(ok bool) {
			if ok {
				guide.Show()
			} else {
				guide.Hide()
			}
		}
		body.Add(guide)
	}
}
