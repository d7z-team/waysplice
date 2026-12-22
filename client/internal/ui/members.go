package ui

import (
	"cmp"
	"strings"
	"time"

	"gopkg.d7z.net/waysplice/client/internal/issuer"
	"gopkg.d7z.net/waysplice/pki"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
)

type memberColumns struct {
	wide        bool
	preview     *themedCard
	loadDetails func()
}

func (l *memberColumns) MinSize(objects []fyne.CanvasObject) fyne.Size {
	return objects[0].MinSize()
}

func (l *memberColumns) Layout(objects []fyne.CanvasObject, size fyne.Size) {
	left, right := objects[0], objects[1]
	l.wide = size.Width >= dp(684)
	if l.preview != nil {
		bg := panel
		if l.wide {
			bg = selected
		}
		if l.preview.bg != bg {
			l.preview.bg = bg
			l.preview.Refresh()
		}
	}
	if !l.wide {
		right.Hide()
		left.Resize(size)
		return
	}
	if load := l.loadDetails; load != nil {
		l.loadDetails = nil
		load()
	}
	right.Show()
	width := (size.Width - dp(16)) / 2
	left.Resize(fyne.NewSize(width, size.Height))
	right.Move(fyne.NewPos(width+dp(16), 0))
	right.Resize(left.Size())
}

func recordAddresses(r issuer.Record) string {
	if r.GrantID == "" {
		return ""
	}
	return r.Member.IPv4.String() + "\n" + r.Member.IPv6.String()
}

func recordFilter(query string) func(issuer.Record) bool {
	query = strings.ToLower(strings.TrimSpace(query))
	return func(r issuer.Record) bool {
		if query == "" {
			return true
		}
		text := r.Name + " " + recordAddresses(r)
		if len(r.CSR) != 0 {
			text += " " + strings.Join(r.Member.Groups, " ") + " " + r.Member.ID.String()
		}
		return strings.Contains(strings.ToLower(text), query)
	}
}

func (s *signing) recordLabel(r issuer.Record) string {
	status := s.T("ca.expires") + " " + r.Expires.Local().Format(time.DateOnly)
	if !time.Now().Before(r.Expires) {
		status = s.T("ca.expired")
	} else if r.Node == nil {
		status = s.T("ca.grantOnly")
	} else if a := s.CAs[r.GrantID]; a.Role == issuer.Site {
		status = s.caLabel(a, false)
	}
	if r.Grant == nil {
		return s.T("ca.nodeCert") + " · " + status
	}
	return r.Member.IPv4.String() + " · " + status
}

func (s *signing) members(cluster issuer.Authority, list *fyne.Container) fyne.CanvasObject {
	id := cluster.ID()
	var records []issuer.Record
	for _, r := range s.current {
		if r.ClusterID == id {
			records = append(records, r)
		}
	}
	if len(records) == 0 {
		list.Add(bodyText(s.T("ca.emptyMembers")))
		list.Add(action(s.T("ca.template"), theme.SettingsIcon(), func() { s.template(cluster, pki.Identity{}, cluster.Config, nil) }))
		return list
	}
	search := entryWithText(s.signingView.search)
	search.SetPlaceHolder(s.T("ca.search"))
	rows, details := container.NewVBox(), container.NewVBox()
	list.Add(search)
	list.Add(rows)
	columns := &memberColumns{}
	left, right := container.NewVScroll(list), container.NewVScroll(details)
	view := container.New(columns, left, right)
	preview := func(r issuer.Record) {
		columns.loadDetails = func() {
			details.Objects = []fyne.CanvasObject{s.recordBody(r, true)}
			right.ScrollToTop()
			right.Refresh()
		}
	}
	search.OnChanged = func(q string) {
		if q != s.signingView.search {
			s.signingView.listOffset = fyne.Position{}
			left.ScrollToTop()
			s.signingView.search = q
		}
		matches := recordFilter(q)
		var items []fyne.CanvasObject
		var active *themedCard
		var current issuer.Record
		columns.preview = nil
		columns.loadDetails = nil
		details.Objects = nil
		for _, r := range records {
			if !matches(r) {
				continue
			}
			var card *themedCard
			row := newRowButton(r.Name, theme.ComputerIcon(), func() {
				s.signingView.member = r.Member.ID
				columns.preview = nil
				active.bg = panel
				active.Refresh()
				active = card
				card.bg = selected
				card.Refresh()
				preview(r)
				if columns.wide {
					view.Refresh()
				} else {
					s.openRecord(r)
				}
			})
			caption := bodyText(s.recordLabel(r))
			caption.SizeName = theme.SizeNameCaptionText
			caption.Importance = widget.LowImportance
			lines := container.New(layout.NewCustomPaddedVBoxLayout(0), bodyText(r.Name), caption)
			card = newThemedCard(panel, 12, 4, 2, s.compactRow(row, lines))
			items = append(items, card)
			if active == nil || r.Member.ID == s.signingView.member {
				active, current = card, r
			}
		}
		if active == nil {
			items = append(items, bodyText(s.T("label.none")))
		} else {
			if current.Member.ID == s.signingView.member {
				active.bg = selected
			} else {
				columns.preview = active
			}
			preview(current)
		}
		rows.Objects = items
		view.Refresh()
	}
	search.OnChanged(search.Text)
	left.ScrollToOffset(s.signingView.listOffset)
	left.OnScrolled = func(offset fyne.Position) { s.signingView.listOffset = offset }
	return view
}

func (s *signing) identityHistory(a issuer.Authority) {
	id := a.ID()
	query := ""
	s.browse(s.T("ca.history"), func() fyne.CanvasObject {
		list := container.NewVBox()
		search := entryWithText(query)
		search.SetPlaceHolder(s.T("ca.search"))
		search.OnChanged = func(text string) {
			query = text
			list.Objects = nil
			older := container.NewVBox()
			matches := recordFilter(text)
			add := func(rows *fyne.Container, records []issuer.Record, icon fyne.Resource, open func(issuer.Record)) {
				for _, r := range records {
					if r.IdentityID != id || !matches(r) {
						continue
					}
					label := s.recordLabel(r)
					if r.ClusterID != "" {
						label = s.caLabel(s.CAs[r.ClusterID], false) + " · " + label
					}
					if rows == older {
						label += "\n" + r.Issued.Local().Format(time.DateTime)
					}
					newRowButton(r.Name, icon, func() { open(r) }).addSummaryTo(rows, label)
				}
			}
			add(list, s.current, theme.DocumentIcon(), s.openRecord)
			add(older, s.archived, theme.HistoryIcon(), s.archivedRecord)
			if len(older.Objects) > 0 {
				list.Add(widget.NewAccordion(widget.NewAccordionItem(s.T("ca.versions"), older)))
			}
			if len(list.Objects) == 0 {
				list.Add(bodyText(s.T("label.none")))
			}
			list.Refresh()
		}
		search.OnChanged(query)
		return container.NewVBox(wrappedHeading(s.CAs[id].Name), search, list)
	})
}

func (s *signing) openRecord(r issuer.Record) {
	title := "ca.details"
	if r.Grant == nil {
		title = "ca.nodeCert"
	}
	s.browse(s.T(title), func() fyne.CanvasObject {
		if next := s.Latest(r); len(next.CSR) > 0 {
			return s.recordBody(next, false)
		}
		return bodyText(s.T("label.none"))
	})
}

func (s *signing) recordBody(r issuer.Record, inline bool) fyne.CanvasObject {
	body := container.NewVBox(card(panel, s.memberSummary(r)))
	signer := s.CAs[cmp.Or(r.GrantID, r.IdentityID)]
	ready := signer.CanSign(time.Now())
	if !ready {
		body.Add(bodyText(s.caStatus(signer)))
		body.Add(action(s.T("ca.actions"), theme.SettingsIcon(), func() { s.authority(signer) }))
	} else if r.Node != nil && r.Grant != nil && len(s.identitySigners(signer.RootID())) == 0 {
		body.Add(bodyText(s.T("ca.missing")))
		body.Add(action(s.T("ca.import"), theme.FolderOpenIcon(), s.importAuthority))
		ready = false
	}
	if ready {
		reissue := action(s.T("ca.reissue"), theme.ViewRefreshIcon(), func() {
			next := r
			next.Previous = r.ID()
			kind := signMember
			if r.Grant == nil {
				kind = signIdentity
			} else if r.Node == nil {
				kind = signGrant
			}
			s.memberForm(issuanceDraft{Request: issuer.Request{Record: next, Approved: r.Member.ID}, kind: kind, origin: s.page})
		})
		reissue.Alignment = widget.ButtonAlignCenter
		reissue.Importance = widget.HighImportance
		if inline {
			reissue.Importance = widget.MediumImportance
		}
		body.Add(reissue)
	}
	s.recordActions(body, r)
	if r.Previous != "" {
		older := container.NewVBox()
		for _, old := range s.archived {
			if old.SameMember(r) {
				newRowButton(old.Name, theme.HistoryIcon(), func() { s.archivedRecord(old) }).addSummaryTo(older, old.Issued.Local().Format(time.DateTime))
			}
		}
		body.Add(widget.NewAccordion(widget.NewAccordionItem(s.T("ca.versions"), older)))
	}
	return body
}

func (s *signing) archivedRecord(r issuer.Record) {
	body := s.memberSummary(r)
	s.recordActions(body, r)
	s.openPage(s.T("ca.versions"), body, false)
}

func (s *signing) recordActions(body *fyne.Container, r issuer.Record) {
	body.Add(action(s.T("ca.deliver"), theme.DocumentSaveIcon(), func() { s.openPage(s.T("ca.deliver"), s.delivery(r), false) }))
	if len(r.Config) > 0 {
		body.Add(action(s.T("ca.deployment"), theme.SettingsIcon(), func() { s.openPage(s.T("ca.deployment"), s.deployment(r), false) }))
	}
	body.Add(action(s.T("ca.certificates"), theme.DocumentIcon(), func() { s.certificateDetails(r.Inspection(s.Vault)) }))
}
