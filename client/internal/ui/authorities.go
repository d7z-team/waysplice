package ui

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"gopkg.d7z.net/waysplice/client/internal/i18n"
	"gopkg.d7z.net/waysplice/client/internal/issuer"
	"gopkg.d7z.net/waysplice/client/internal/workspace"
	"gopkg.d7z.net/waysplice/pki"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
)

func (s *signing) editCA(a issuer.Authority, keep *page, change func(*issuer.Authority) error) {
	s.commit(keep, func(v *issuer.Vault) error {
		id := a.ID()
		next, ok := v.CAs[id]
		if !ok || !a.SameSettings(next) {
			return i18n.Problem{Code: "workspace.changed"}
		}
		if err := change(&next); err != nil {
			return err
		}
		v.CAs[id] = next
		return nil
	}, nil)
}

func (s *signing) authorities() fyne.CanvasObject {
	create := action(s.T("ca.newRoot"), theme.ContentAddIcon(), func() { s.createCA(issuer.Authority{}, issuer.Root) })
	imp := action(s.T("ca.import"), theme.FolderOpenIcon(), s.importAuthority)
	body := container.NewVBox(container.New(&actionLayout{equal: true}, create, imp))
	body.Add(action(s.T("ca.request"), theme.DocumentCreateIcon(), s.requestCA))
	for _, key := range slices.Sorted(maps.Keys(s.Pending)) {
		p := s.Pending[key]
		newRowButton(p.CSR.Subject.CommonName, theme.DocumentCreateIcon(), func() { s.pendingCA(p) }).addSummaryTo(body, s.T("request.pending"))
	}
	if len(s.CAs) == 0 && len(s.Pending) == 0 {
		create.Importance = widget.HighImportance
		body.Add(bodyText(s.T("ca.empty")))
		body.Add(action(s.T("ca.restore"), theme.FolderOpenIcon(), s.openBackup))
	}
	var branch func(*fyne.Container, string, int)
	branch = func(rows *fyne.Container, key string, depth int) {
		a := s.CAs[key]
		row := container.NewVBox()
		s.caRow(row, a)
		if depth > 0 {
			rows.Add(widget.NewSeparator())
		}
		rows.Add(container.New(layout.NewCustomPaddedLayout(0, 0, dp(float32(min(depth, 5))*16), 0), row))
		for _, child := range s.children[key] {
			branch(rows, child, depth+1)
		}
	}
	for _, id := range s.children[""] {
		rows := container.NewVBox()
		branch(rows, id, 0)
		body.Add(card(panel, rows))
	}
	return body
}

func (s *signing) caRow(rows *fyne.Container, a issuer.Authority) {
	icon := theme.DocumentIcon()
	switch a.Role {
	case issuer.Root:
		icon = theme.HomeIcon()
	case issuer.Identity:
		icon = theme.AccountIcon()
	case issuer.Cluster:
		icon = theme.GridIcon()
	}
	newRowButton(s.caLabel(a, false), icon, func() { s.authority(a) }).addSummaryTo(rows, s.caStatus(a)+" · "+a.Expires().Local().Format(time.DateOnly))
}

func (s *signing) authority(a issuer.Authority) {
	id := a.ID()
	var more *rowButton
	more = newRowButton(s.T("ca.actions"), theme.MoreVerticalIcon(), func() {
		current := s.CAs[id]
		s.showMenu(more, []*fyne.MenuItem{
			fyne.NewMenuItemWithIcon(s.T("network.rename"), theme.DocumentCreateIcon(), func() {
				name := entryWithText(current.Name)
				e := s.edit(s.T("network.rename"), container.NewVBox(bodyText(s.T("ca.name")), name))
				s.validateDisplayName(name, e.submit, current.Name)
				e.watch(name)
				e.submit.OnTapped = func() {
					value := strings.TrimSpace(name.Text)
					s.editCA(current, e.parent, func(next *issuer.Authority) error { next.Name = value; return nil })
				}
			}),
			fyne.NewMenuItemWithIcon(s.T("action.delete"), theme.DeleteIcon(), func() {
				plan, err := s.ReviewRemoval(id)
				if err != nil {
					s.details(s.T("action.delete"), bodyText(s.Explain(err)))
					return
				}
				warning := s.T("ca.delete", current.Name)
				if current.Role == issuer.Cluster {
					warning = s.T("ca.deleteCluster", current.Name)
					for _, child := range s.order {
						if site, ok := plan.CAs[child]; ok && child != id {
							warning += "\n" + s.T("ca.site") + " · " + s.caLabel(site, false)
						}
					}
				}
				if n := plan.RecordCount(); n > 0 {
					warning += "\n" + s.T("ca.history") + " · " + fmt.Sprint(n)
				}
				s.confirm(warning, s.T("action.delete"), func() { s.commit(s.root, plan.Apply, nil) })
			}),
		}, false)
	})
	e := s.browse(s.caLabel(a, false), func() fyne.CanvasObject {
		return s.authorityBody(s.CAs[id])
	}, more)
	e.caID = id
}

func (s *signing) addChildCAs(body *fyne.Container, a issuer.Authority, canSign bool) {
	children := container.NewVBox()
	for _, id := range s.children[a.ID()] {
		s.caRow(children, s.CAs[id])
	}
	if canSign && a.RemainingDepth() != 0 {
		roles := []issuer.Role{issuer.Site}
		switch a.Role {
		case issuer.Root:
			roles = []issuer.Role{issuer.Cluster, issuer.Identity}
		case issuer.Identity:
			roles = []issuer.Role{issuer.Identity}
		}
		for _, role := range roles {
			children.Add(action(s.T("ca.child", s.T("ca."+string(role))), theme.ContentAddIcon(), func() { s.createCA(a, role) }))
		}
	}
	if len(children.Objects) > 0 {
		body.Add(card(panel, children))
	}
}

func (s *signing) authorityBody(a issuer.Authority) fyne.CanvasObject {
	id := a.ID()
	box := container.NewVBox(wrappedHeading(s.caStatus(a)))
	if parent := a.ParentID(); parent != "" {
		box.Add(kvRow(s.T("ca.parent"), bodyText(s.caLabel(s.CAs[parent], true))))
	}
	if a.ClusterID != "" {
		box.Add(kvRow(s.T("network.title"), bodyText(a.Plan().Network())))
		box.Add(kvRow(s.T("ca.prefixes"), monoText(addressLines(a.Ranges()))))
		scope := a.Scope()
		routeLabel := "ca.routeScope"
		if a.Role == issuer.Site {
			box.Add(kvRow(s.T("identity.groups"), bodyText(cmp.Or(strings.Join(scope.Groups, ", "), s.T("label.none")))))
			routeLabel = "ca.delegation"
		}
		box.Add(kvRow(s.T(routeLabel), bodyText(cmp.Or(addressLines(scope.RoutedPrefixes), s.T("label.none")))))
		box.Add(kvRow(s.T("ca.pools"), bodyText(cmp.Or(addressLines(scope.AnycastPools), s.T("label.none")))))
	}
	box.Add(kvRow(s.T("ca.expires"), bodyText(a.Expires().Local().Format(time.DateOnly))))
	if depth := a.RemainingDepth(); depth >= 0 {
		box.Add(kvRow(s.T("ca.depthLeft"), bodyText(fmt.Sprint(depth))))
	}
	body := container.NewVBox(card(panel, box))
	canSign := a.CanSign(time.Now())
	if a.ClusterID != "" && canSign {
		body.Add(s.enrollment(a, true))
	}
	s.addChildCAs(body, a, canSign)
	if a.ClusterID == "" {
		if canSign {
			sign := action(s.T("ca.nodeOnly"), theme.DocumentCreateIcon(), func() { s.requests(a, signIdentity, "") })
			if a.Role == issuer.Identity {
				sign.Importance = widget.HighImportance
			}
			body.Add(sign)
		}
		body.Add(action(s.T("ca.history"), theme.HistoryIcon(), func() { s.identityHistory(a) }))
	} else if a.Role == issuer.Site {
		members := container.NewVBox()
		for _, r := range s.current {
			if r.GrantID == id {
				newRowButton(r.Name, theme.AccountIcon(), func() { s.openRecord(r) }).addSummaryTo(members, s.recordLabel(r))
			}
		}
		if len(members.Objects) > 0 {
			body.Add(bodyText(s.T("ca.members")))
			body.Add(card(panel, members))
		}
	} else {
		body.Add(action(s.T("ca.members"), theme.AccountIcon(), func() { s.selectCluster(a.ClusterID) }))
	}
	if len(a.Key) == 0 {
		body.Add(action(s.T("ca.addKey"), theme.FolderOpenIcon(), func() { s.importCAForm(a) }))
	}
	tools := container.NewVBox()
	if !s.mobile {
		tools.Add(s.cliButton(func() { s.caCLI(a) }))
	}
	newRowButton(s.T("ca.certificates"), theme.DocumentIcon(), func() { s.certificateDetails(issuer.Inspection{CA: a.Chain}) }).addSummaryTo(tools, a.Chain[0].Subject.CommonName)
	tools.Add(action(s.T("ca.chain"), theme.DocumentSaveIcon(), func() { s.saveFile(workspace.PortableName(a.Name)+".pem", pki.EncodeCertificatesPEM(a.Chain), false) }))
	if len(a.Key) > 0 {
		newRowButton(s.T("ca.key"), theme.LoginIcon(), func() { s.privateKey(a) }).addSummaryTo(tools, s.T("ca.encrypted"))
	}
	newRowButton(s.T("ca.signSettings"), theme.SettingsIcon(), func() {
		crl, ocsp, options := s.revocationFields(a)
		e := s.edit(s.T("ca.signSettings"), options)
		e.watch(crl, ocsp)
		e.submit.OnTapped = func() {
			urls, responders := crl.values(), ocsp.values()
			s.editCA(a, e.parent, func(next *issuer.Authority) error { next.CRL, next.OCSP = urls, responders; return nil })
		}
	}).addSummaryTo(tools, "CRL / OCSP")
	body.Add(card(panel, tools))
	return body
}
