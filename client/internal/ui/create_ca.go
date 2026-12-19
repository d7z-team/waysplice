package ui

import (
	"cmp"
	"crypto/sha256"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"gopkg.d7z.net/waysplice/client/internal/i18n"
	"gopkg.d7z.net/waysplice/client/internal/issuer"
	"gopkg.d7z.net/waysplice/client/internal/profile"
	"gopkg.d7z.net/waysplice/internal/limits"
	"gopkg.d7z.net/waysplice/pki"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
)

func (s *signing) valueField(hint string, initial []string, normalize func(string) (string, error)) *valueList {
	l := &valueList{Container: container.NewVBox(), c: s.client, placeholder: hint, normalize: normalize, changed: func() {}}
	l.reset(initial)
	return l
}

func (s *signing) revocationFields(body *fyne.Container, a issuer.Authority) (*valueList, *valueList) {
	normalize := func(raw string) (string, error) {
		if !pki.ValidRevocationURL(raw) {
			return "", fmt.Errorf("invalid CRL/OCSP URL: %s", raw)
		}
		return raw, nil
	}
	crl := s.valueField("https://…", a.CRL, normalize)
	ocsp := s.valueField("https://…", a.OCSP, normalize)
	crl.keepCommas, ocsp.keepCommas = true, true
	body.Add(widget.NewAccordion(widget.NewAccordionItem("CRL / OCSP", container.NewVBox(bodyText(s.T("ca.endpoints")), widget.NewLabel("CRL"), crl.Container, widget.NewLabel("OCSP"), ocsp.Container))))
	return crl, ocsp
}

func normalizeIP(raw string) (string, error) {
	ip, err := netip.ParseAddr(raw)
	return ip.String(), err
}

func normalizePrefix(raw string) (string, error) {
	p, err := netip.ParsePrefix(raw)
	if err == nil && p != p.Masked() {
		return "", fmt.Errorf("expected %s", p.Masked())
	}
	return p.String(), err
}

func parseValues[T any](list *valueList, parse func(string) (T, error)) ([]T, error) {
	var result []T
	for _, text := range list.values() {
		value, err := parse(text)
		if err != nil {
			return nil, err
		}
		result = append(result, value)
	}
	return result, nil
}

func entryWithText(text string) *formEntry {
	e := newFormEntry()
	e.SetText(text)
	return e
}

func (s *signing) grantGroups(body *fyne.Container, a issuer.Authority, initial []string) (fyne.CanvasObject, func() []string) {
	if a.Role == issuer.Site {
		allowed := a.Scope().Groups
		choices := widget.NewCheckGroup(allowed, nil)
		choices.SetSelected(slices.Clone(initial))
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

func (s *signing) delegationFields(parent issuer.Authority, name *formEntry, fields, options *fyne.Container) (delegationFields, []fyne.CanvasObject) {
	var delegation delegationFields
	var watch []fyne.CanvasObject
	mesh, v4, v6 := newFormEntry(), newFormEntry(), newFormEntry()
	v4.SetPlaceHolder("IPv4 / CIDR")
	v6.SetPlaceHolder("IPv6 / CIDR")
	if parent.ClusterID != "" {
		mesh.SetText(parent.Plan().Network())
		fields.Add(monoText(addressLines(parent.Ranges())))
		control, values := s.grantGroups(options, parent, nil)
		delegation.groups = values
		watch = append(watch, control)
	} else {
		a, b := issuer.SuggestPrefixes()
		v4.SetText(a.String())
		v6.SetText(b.String())
		raw := b.Addr().As16()
		fallback := fmt.Sprintf("mesh-%x", raw[1:6])
		mesh.SetPlaceHolder(fallback)
		name.OnChanged = func(text string) {
			id := strings.ToLower(strings.TrimSpace(text))
			if !pki.ValidName(id) {
				id = fallback
			}
			mesh.SetPlaceHolder(id)
		}
		options.Add(bodyText(s.T("ca.networkID")))
		options.Add(mesh)
	}
	fields.Add(bodyText(s.T("ca.prefixes")))
	fields.Add(v4)
	fields.Add(v6)
	routes := s.valueField("CIDR", nil, normalizePrefix)
	pools := s.valueField("CIDR", nil, normalizePrefix)
	options.Add(bodyText(s.T("identity.prefixes")))
	options.Add(routes.Container)
	options.Add(bodyText(s.T("ca.pools")))
	options.Add(pools.Container)
	delegation.network, delegation.v4, delegation.v6 = mesh, v4, v6
	delegation.routes, delegation.pools = routes, pools
	return delegation, append(watch, v4, v6, mesh, routes, pools)
}

func (f delegationFields) apply(cfg *pki.CAProfile, cluster bool) error {
	scope := &pki.Scope{Network: cmp.Or(strings.TrimSpace(f.network.Text), f.network.PlaceHolder), Cluster: cluster}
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

func (s *signing) createCA(parent issuer.Authority, role issuer.Role) {
	title := s.T("ca.child", s.T("ca."+string(role)))
	name := newFormEntry()
	name.SetPlaceHolder(s.T("ca.name"))
	algorithm := s.algorithmField("ml-dsa-87")
	localAlgorithm := container.NewVBox(bodyText(s.T("request.algorithm")), algorithm)
	pass := secretField(s.T("ca.newPass"))
	unlock := secretField(s.T("ca.parentPass"))
	body := container.NewVBox()
	years, depth := entryWithText("5"), entryWithText("0")
	if role == issuer.Root {
		title = s.T("ca.newRoot")
		years.SetText("10")
		depth.SetText("2")
	} else {
		body.Add(bodyText(s.T("ca.parent", parent.Name)))
		if role == issuer.Cluster && parent.RemainingDepth() != 1 {
			depth.SetText("1")
		}
	}
	body.Add(name)
	var external issuer.CARequest
	var approved *widget.Check
	if role != issuer.Root {
		approved = widget.NewCheck(s.T("ca.checked"), nil)
		request := container.NewVBox()
		useLocal := action(s.T("ca.local"), theme.AccountIcon(), func() {
			external = issuer.CARequest{}
			request.RemoveAll()
			pass.Show()
			localAlgorithm.Show()
		})
		loadCSR := func(data []byte) error {
			csr, err := pki.ParseCSR(data)
			if err != nil {
				return err
			}
			external.CSR = csr.Raw
			external.Approved = sha256.Sum256(csr.RawSubjectPublicKeyInfo)
			approved.SetChecked(false)
			pass.Hide()
			pass.SetText("")
			localAlgorithm.Hide()
			request.Objects = []fyne.CanvasObject{
				bodyText(certificateAlgorithms(csr.PublicKey, csr.PublicKeyAlgorithm, csr.SignatureAlgorithm)),
				s.fingerprint("SPKI", external.Approved.String()), approved, useLocal,
			}
			request.Refresh()
			return nil
		}
		body.Add(action(s.T("ca.external"), theme.FolderOpenIcon(), func() {
			s.readFile(limits.CertificateFile, loadCSR)
		}))
		body.Add(request)
		body.Add(unlock)
	}
	body.Add(pass)
	advanced := container.NewVBox(localAlgorithm,
		bodyText(s.T("ca.years")), years, bodyText(s.T("ca.depth")), depth)
	watch := []fyne.CanvasObject{name, pass, unlock, years, depth, algorithm}
	var withCluster *widget.Check
	var clusterName, clusterYears, clusterDepth *formEntry
	var delegation delegationFields
	if role != issuer.Identity {
		fields, options := container.NewVBox(), container.NewVBox()
		label := name
		if role == issuer.Root {
			withCluster = widget.NewCheck(s.T("ca.withCluster"), nil)
			clusterName, clusterYears, clusterDepth = newFormEntry(), entryWithText("5"), entryWithText("1")
			label = clusterName
			clusterName.SetPlaceHolder(s.T("ca.clusterName"))
			fields.Add(clusterName)
			fields.Add(bodyText(s.T("ca.sharedPass")))
			options.Add(heading(s.T("ca.cluster")))
			options.Add(bodyText(s.T("ca.years")))
			options.Add(clusterYears)
			options.Add(bodyText(s.T("ca.depth")))
			options.Add(clusterDepth)
			fields.Hide()
			options.Hide()
			withCluster.OnChanged = func(on bool) {
				if on {
					fields.Show()
					options.Show()
				} else {
					fields.Hide()
					options.Hide()
				}
			}
			body.Add(withCluster)
			watch = append(watch, withCluster)
		}
		var controls []fyne.CanvasObject
		delegation, controls = s.delegationFields(parent, label, fields, options)
		body.Add(fields)
		advanced.Add(options)
		if role != issuer.Root {
			watch = append(watch, controls...)
		}
	}
	body.Add(widget.NewAccordion(widget.NewAccordionItem(s.T("ca.advanced"), advanced)))
	crl, ocsp := s.revocationFields(body, issuer.Authority{})
	e := s.edit(title, body)
	e.watch(append(watch, crl, ocsp)...)
	changed := e.dirty
	e.dirty = func() bool { return len(external.CSR) != 0 || changed() }
	e.submit.SetText(s.T("action.create"))
	e.submit.OnTapped = func() {
		req := external
		if len(req.CSR) > 0 && !approved.Checked {
			e.fail(s.T("ca.checked"))
			return
		}
		now := time.Now().UTC().Truncate(time.Second)
		setTerm := func(cfg *pki.CAProfile, years, depth *formEntry) bool {
			expires, ok := certificateExpiry(now, years)
			levels, err := strconv.Atoi(strings.TrimSpace(depth.Text))
			if !ok || err != nil || levels < -1 || levels > 999 {
				e.fail(s.T("ca.invalidTerm"))
				return false
			}
			cfg.NotBefore, cfg.NotAfter, cfg.MaxPathLen = now, expires, levels
			return true
		}
		req.Name = strings.TrimSpace(name.Text)
		req.CRL, req.OCSP = crl.values(), ocsp.values()
		if len(req.CSR) == 0 {
			req.Algorithm, req.Password = algorithms[algorithm.SelectedIndex()].id, pass.Text
		}
		if !setTerm(&req.Profile, years, depth) {
			return
		}
		var cluster *issuer.CARequest
		target := &req
		if withCluster != nil && withCluster.Checked {
			cluster = new(req)
			target = cluster
			cluster.Name = strings.TrimSpace(clusterName.Text)
			if cluster.Name == "" {
				e.fail(s.T("ca.clusterName"))
				return
			}
			if !setTerm(&cluster.Profile, clusterYears, clusterDepth) {
				return
			}
		}
		if cluster != nil || role == issuer.Cluster || role == issuer.Site {
			if err := delegation.apply(&target.Profile, role != issuer.Site); err != nil {
				e.fail(s.Explain(err))
				return
			}
		}
		parentPass := unlock.Text
		pass.SetText("")
		unlock.SetText("")
		var created issuer.Authority
		s.commit(func(v *issuer.Vault) error {
			var err error
			if role == issuer.Root {
				created, err = v.CreateRoot(req, cluster)
			} else {
				signer, unlockErr := v.CAs[parent.ID()].Unlock(parentPass)
				if unlockErr != nil {
					return unlockErr
				}
				created, err = v.CreateChild(signer, req)
			}
			return err
		}, func() { s.authority(created) })
	}
}
