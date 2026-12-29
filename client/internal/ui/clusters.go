package ui

import (
	"slices"
	"strings"
	"time"

	"gopkg.d7z.net/waysplice/client/internal/issuer"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
)

func (s *signing) selectCluster(id string) {
	if s.signingView.cluster != id {
		s.signingView = signingSelection{cluster: id}
	}
	s.signingView.manage = false
	s.popPages(s.root)
	s.root.refreshSigning()
	s.root.scroll.ScrollToTop()
}

func (s *signing) clusters() fyne.CanvasObject {
	var clusters []string
	for _, id := range s.order {
		if s.CAs[id].Role == issuer.Cluster {
			clusters = append(clusters, id)
		}
	}
	create := action(s.T("ca.child", s.T("ca.cluster")), theme.ContentAddIcon(), s.newCluster)
	if len(clusters) == 0 {
		create.Importance = widget.HighImportance
		create.Alignment = widget.ButtonAlignCenter
		return container.NewVBox(pad(0, 12, wrappedHeading(s.T("ca.emptyCluster"))), create, card(panel, container.NewVBox(
			action(s.T("ca.import"), theme.FolderOpenIcon(), s.importAuthority),
			action(s.T("ca.restore"), theme.FolderOpenIcon(), s.openBackup))))
	}
	choices := func() fyne.CanvasObject {
		rows := container.NewVBox()
		for _, id := range clusters {
			cluster := s.CAs[id]
			newRowButton(s.caLabel(cluster, false), theme.GridIcon(), func() { s.selectCluster(id) }).addSummaryTo(rows, s.clusterLabel(cluster))
		}
		return container.NewVBox(card(panel, rows), create)
	}
	if !slices.Contains(clusters, s.signingView.cluster) {
		if len(clusters) > 1 {
			return choices()
		}
		s.signingView = signingSelection{cluster: clusters[0]}
	}
	id := s.signingView.cluster
	a := s.CAs[id]
	selector := newRowButton(s.caLabel(a, false), theme.GridIcon(), func() {
		s.openPage(s.T("ca.clusters"), choices(), false)
	})
	list := container.NewVBox(card(panel, selector.withLabel(bodyText(s.clusterLabel(a)))))
	grants := s.grantSigners(id)
	if len(grants) > 0 {
		list.Add(s.enrollment(s.CAs[grants[0]], false))
	} else {
		list.Add(bodyText(s.caStatus(a)))
		list.Add(action(s.T("ca.cluster"), theme.DocumentIcon(), func() { s.authority(a) }))
	}
	settings := action(s.T("ca.clusterSettings"), theme.SettingsIcon(), func() { s.clusterSettings(id) })
	templates := action(s.T("template.title"), theme.DocumentIcon(), func() { s.templates(id) })
	ledger := action(s.T("ca.ledger"), theme.ListIcon(), func() { s.addressLedger(id) })
	list.Add(container.New(&actionLayout{equal: true}, templates, ledger))
	list.Add(settings)
	list.Add(heading(s.T("ca.members")))
	return s.members(a, list)
}

func (s *signing) clusterLabel(a issuer.Authority) string {
	return a.Plan().Network() + " · " + s.caLabel(s.CAs[a.RootID()], true)
}

func (s *signing) grantSigners(cluster string) []string {
	now := time.Now()
	var ids []string
	if s.CAs[cluster].CanSign(now) {
		ids = append(ids, cluster)
	}
	for _, id := range s.order {
		a := s.CAs[id]
		if a.Role == issuer.Site && a.ClusterID == cluster && a.CanSign(now) {
			ids = append(ids, id)
		}
	}
	return ids
}

func (s *signing) enrollment(a issuer.Authority, includeGrant bool) fyne.CanvasObject {
	body := container.NewVBox()
	signers := s.identitySigners(a.RootID())
	if len(signers) > 0 {
		enroll := action(s.T("ca.enroll"), theme.AccountIcon(), func() { s.requests(a, signMember, "") })
		enroll.Importance = widget.HighImportance
		enroll.Alignment = widget.ButtonAlignCenter
		body.Add(enroll)
	} else {
		body.Add(bodyText(s.T("ca.missing")))
		body.Add(action(s.T("ca.import"), theme.FolderOpenIcon(), s.importAuthority))
	}
	if len(signers) == 0 || includeGrant {
		grant := action(s.T("ca.grantOnly"), theme.DocumentCreateIcon(), func() { s.requests(a, signGrant, "") })
		if len(signers) == 0 {
			grant.Importance = widget.HighImportance
		}
		body.Add(grant)
	}
	return body
}

func (s *signing) clusterSettings(id string) {
	s.browse(s.T("ca.clusterSettings"), func() fyne.CanvasObject {
		a, ok := s.CAs[id]
		if !ok {
			return bodyText(s.T("ca.emptyCluster"))
		}
		box := container.NewVBox(wrappedHeading(a.Name), bodyText(s.clusterLabel(a)))
		s.caRow(box, a)
		body := container.NewVBox(card(panel, box))
		canSign := a.CanSign(time.Now())
		if canSign {
			body.Add(action(s.T("ca.grantOnly"), theme.DocumentCreateIcon(), func() { s.requests(a, signGrant, "") }))
		}
		s.addChildCAs(body, a, canSign)
		return body
	})
}

func (s *signing) addressLedger(id string) {
	query := ""
	s.browse(s.T("ca.ledger"), func() fyne.CanvasObject {
		cluster := s.CAs[id]
		search := entryWithText(query)
		search.SetPlaceHolder(s.T("ca.search"))
		entries := container.NewVBox()
		search.OnChanged = func(q string) {
			query = q
			matches := recordFilter(q)
			members, external := container.NewVBox(), container.NewVBox()
			for _, r := range s.current {
				if r.ClusterID == id && matches(r) {
					newRowButton(r.Name, theme.AccountIcon(), func() { s.openRecord(r) }).addSummaryTo(members, recordAddresses(r))
				}
			}
			for _, r := range slices.Backward(s.History) {
				if r.ClusterID == id && len(r.CSR) == 0 && matches(r) {
					newRowButton(r.Name, theme.DocumentIcon(), func() {
						s.openPage(s.T("ca.reserved"), container.NewVBox(wrappedHeading(r.Name), monoText(recordAddresses(r)), kvRow(s.T("ca.registered"), bodyText(r.Issued.Local().Format(time.DateTime)))), false)
					}).addSummaryTo(external, recordAddresses(r))
				}
			}
			entries.Objects = nil
			if len(members.Objects) > 0 {
				entries.Add(bodyText(s.T("ca.addresses")))
				entries.Add(card(panel, members))
			}
			if len(external.Objects) > 0 {
				entries.Add(bodyText(s.T("ca.reserved")))
				entries.Add(card(panel, external))
			}
			if len(entries.Objects) == 0 {
				entries.Add(bodyText(s.T("label.none")))
			}
			entries.Refresh()
		}
		search.OnChanged(query)
		return container.NewVBox(wrappedHeading(cluster.Name), action(s.T("ca.reserve"), theme.ContentAddIcon(), func() { s.reserve(cluster) }), search, entries)
	})
}

func (s *signing) reserve(a issuer.Authority) {
	name, ip4, ip6 := newFormEntry(), newFormEntry(), newFormEntry()
	name.SetPlaceHolder(s.T("ca.name"))
	ip4.SetPlaceHolder("IPv4")
	ip6.SetPlaceHolder("IPv6")
	e := s.edit(s.T("ca.reserve"), container.NewVBox(bodyText(s.T("ca.name")), name, bodyText("IPv4"), ip4, bodyText("IPv6"), ip6))
	e.watch(name, ip4, ip6)
	e.submit.OnTapped = func() {
		pair, err := memberAddresses(ip4, ip6)
		if err != nil {
			e.fail(s.Explain(err))
			return
		}
		label := strings.TrimSpace(name.Text)
		s.commit(e.parent, func(v *issuer.Vault) error { return v.Reserve(a.ID(), label, pair) }, nil)
	}
}
