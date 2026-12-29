package ui

import (
	"cmp"
	"crypto/x509"
	"io"
	"maps"
	"slices"
	"strings"
	"time"

	"gopkg.d7z.net/waysplice/client/internal/issuer"
	"gopkg.d7z.net/waysplice/internal/limits"
	"gopkg.d7z.net/waysplice/pki"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
)

type signing struct {
	*client
	*issuer.Vault
	order             []string
	children          map[string][]string
	current, archived []issuer.Record
	root              *page
	nameCounts        map[caNameKey]int
}

type caNameKey struct {
	role issuer.Role
	name string
}

func newSigning(c *client, v *issuer.Vault) signing {
	ids := slices.SortedFunc(maps.Keys(v.CAs), func(a, b string) int {
		return cmp.Or(strings.Compare(v.CAs[a].Name, v.CAs[b].Name), strings.Compare(a, b))
	})
	counts := make(map[caNameKey]int, len(ids))
	children := make(map[string][]string)
	for _, id := range ids {
		a := v.CAs[id]
		counts[caNameKey{a.Role, a.Name}]++
		parent := a.ParentID()
		children[parent] = append(children[parent], id)
	}
	current, archived := v.Issuances()
	return signing{client: c, Vault: v, order: ids, children: children, nameCounts: counts, current: current, archived: archived}
}

func (c *client) openSigning() {
	c.loadSigning((*signing).home)
}

func (c *client) loadSigning(show func(*signing)) {
	if c.busy {
		return
	}
	readInput(c, "error.load", (issuer.Store{Dir: c.store.Dir}).Load, func(v *issuer.Vault) error {
		s := newSigning(c, v)
		show(&s)
		return nil
	})
}

func (s *signing) commit(keep *page, change func(*issuer.Vault) error, done func()) {
	e := s.page
	if s.busy {
		return
	}
	if e.submit != nil {
		if !e.beginSave() {
			return
		}
	} else {
		s.setBusy(true)
		e.scroll.Hide()
	}
	go func() {
		v, err := (issuer.Store{Dir: s.store.Dir}).Update(change)
		fyne.Do(func() {
			if err != nil {
				if e.submit == nil {
					e.scroll.Show()
				}
				s.saveFailed(err)
				return
			}
			next := newSigning(s.client, v)
			next.root = s.root
			*s = next
			for view := keep; view != nil; view = view.parent {
				if view.caID == "" {
					continue
				}
				a, ok := s.CAs[view.caID]
				if !ok {
					keep = s.root
					break
				}
				view.title.SetText(s.caLabel(a, false))
			}
			s.popPages(keep)
			if keep == e {
				e.scroll.Show()
			}
			for view := keep; view != nil; view = view.parent {
				if view.refreshSigning != nil {
					view.refreshSigning()
				}
			}
			s.setBusy(false)
			if done != nil {
				done()
			}
			s.showFeedback("action.saved")
		})
	}()
}

func (s *signing) readFile(limit limits.File, use func([]byte) error) {
	openFile(s.client, inputPrompt{title: s.T("action.open")}, limit.Read, use)
}

func (s *signing) caRole(role issuer.Role) string {
	name := s.T("ca." + string(role))
	if role == issuer.Root {
		return name
	}
	return s.T("ca.intermediate", name)
}

func (s *signing) caLabel(a issuer.Authority, withRole bool) string {
	label := a.Name
	if withRole {
		label += " · " + s.T("ca."+string(a.Role))
	}
	if s.nameCounts[caNameKey{a.Role, a.Name}] > 1 {
		if parent, ok := s.CAs[a.ParentID()]; ok {
			label += " · " + parent.Name
		}
		label += " · " + a.ID()[:8]
	}
	return label
}

func (s *signing) caLabels(choices []string) []string {
	labels := make([]string, len(choices))
	for i, id := range choices {
		labels[i] = s.caLabel(s.CAs[id], true)
	}
	return labels
}

func (s *signing) caStatus(a issuer.Authority) string {
	status := s.caRole(a.Role)
	now := time.Now()
	if !now.Before(a.Expires()) {
		status += " · " + s.T("ca.expired")
	} else if slices.ContainsFunc(a.Chain, func(cert *x509.Certificate) bool { return now.Before(cert.NotBefore) }) {
		status += " · " + s.T("ca.future")
	}
	if len(a.Key) == 0 {
		status += " · " + s.T("ca.public")
	} else if a.CanSign(now) {
		status += " · " + s.T("ca.ready")
	} else {
		status += " · " + s.T("ca.encrypted")
	}
	return status
}

type signingSelection struct {
	cluster, search string
	member          pki.PeerID
	listOffset      fyne.Position
	manage          bool
}

// Rebuild saved data in place so the enclosing page keeps its scroll offset.
func (s *signing) browse(title string, build func() fyne.CanvasObject, actions ...fyne.CanvasObject) *page {
	body := container.NewStack()
	e := s.openPage(title, body, false, actions...)
	e.refreshSigning = func() {
		body.Objects = []fyne.CanvasObject{build()}
		body.Refresh()
		e.scroll.Refresh()
	}
	e.refreshSigning()
	return e
}

func (s *signing) inspectInput() {
	prompt := inputPrompt{title: s.T("ca.inspect"), failure: "ca.inspectFailed"}
	chooseInput(s.client, prompt, issuer.Inspect, func(item issuer.Inspection) error { s.inspect(item); return nil })
}

func (s *signing) backup() {
	s.confirm(s.T("ca.backupWarning"), s.T("ca.backup"), func() { s.prepareExport("waysplice-ca.zip", true, s.Backup) })
}

func (s *signing) home() {
	if s.signingOnly {
		s.signingDesk()
		return
	}
	var more *rowButton
	more = newRowButton(s.T("ca.tools"), theme.MoreVerticalIcon(), func() {
		items := []*fyne.MenuItem{fyne.NewMenuItemWithIcon(s.T("ca.inspect"), theme.SearchIcon(), s.inspectInput)}
		if len(s.CAs)+len(s.Pending) > 0 {
			items = append(items, fyne.NewMenuItemWithIcon(s.T("ca.backup"), theme.DocumentSaveIcon(), s.backup))
		}
		items = append(items, fyne.NewMenuItemWithIcon(s.T("ca.restore"), theme.FolderOpenIcon(), s.openBackup))
		s.showMenu(more, items, false)
	})
	s.root = s.browse(s.T("ca.title"), func() fyne.CanvasObject {
		switchView := func(manage bool) {
			if s.busy || s.signingView.manage == manage {
				return
			}
			s.signingView.manage = manage
			s.root.refreshSigning()
			s.root.scroll.ScrollToTop()
		}
		clusters := action(s.T("ca.clusters"), nil, func() { switchView(false) })
		authorities := action(s.T("ca.manage"), nil, func() { switchView(true) })
		clusters.Alignment, authorities.Alignment = widget.ButtonAlignCenter, widget.ButtonAlignCenter
		tabs := container.New(&actionLayout{equal: true}, clusters, authorities)
		if s.signingView.manage {
			authorities.Importance = widget.MediumImportance
			return container.NewVBox(tabs, s.authorities())
		}
		clusters.Importance = widget.MediumImportance
		return container.NewBorder(tabs, nil, nil, nil, s.clusters())
	}, more)
	if s.nav != nil {
		s.nav.selectSection(s.nav.signing)
	}
}

func (s *signing) openBackup() {
	openFile(s.client, inputPrompt{title: s.T("ca.restore")}, func(r io.Reader) (*issuer.Vault, error) {
		data, err := limits.Backup.Read(r)
		if err != nil {
			return nil, err
		}
		defer clear(data)
		return issuer.ReadBackup(data)
	}, s.restore)
}

// The signing desk owns the base page. Nested editors use the same page stack
// and discard checks as the network client.
func (s *signing) signingDesk() {
	c := s.client
	n := &navigation{client: c, dock: container.NewStack(), rebuildDesk: s.signingDesk}
	c.nav = n
	c.subscribers = nil
	n.menu = newRowButton(c.T("ca.tools"), theme.MenuIcon(), n.open)
	title := wrappedHeading("")
	label, feedback := newFeedback()
	view := container.NewStack()
	scroll := container.NewVScroll(view)
	header := container.NewBorder(nil, nil, n.menu, centerY(label), centerY(title))
	base := container.NewBorder(header, nil, nil, nil, scroll)
	s.root = &page{c: c, content: base, title: title, scroll: scroll, feedback: feedback, onClose: func() {}}
	c.page = s.root
	c.main = container.NewStack(base)
	link := func(key string, icon fyne.Resource, open func()) *themedCard {
		row := newRowButton(c.T(key), icon, func() {
			n.dismiss()
			if c.nav == n {
				c.leave(s.root, func() {
					if c.nav == n {
						open()
					}
				})
			}
		})
		row.dismiss = n.dismiss
		return newThemedCard(panel, 16, 2, 2, c.compactRow(row, container.NewVBox(bodyText(row.title))))
	}
	section := func(manage bool) func() {
		return func() { s.signingView.manage = manage; s.root.refreshSigning(); scroll.ScrollToTop() }
	}
	n.current = link("ca.clusters", theme.GridIcon(), section(false))
	n.signing = link("ca.manage", theme.DocumentIcon(), section(true))
	n.settings = link("preferences.title", theme.SettingsIcon(), c.applicationSettings)
	backup := link("ca.backup", theme.DocumentSaveIcon(), s.backup)
	menu := container.NewVBox(pad(8, 4, container.NewBorder(nil, nil, c.brand(32), nil, centerY(heading("Waysplice")))),
		bodyText(c.T("mode.signing")), widget.NewSeparator(), n.current, n.signing, widget.NewSeparator(),
		link("ca.inspect", theme.SearchIcon(), s.inspectInput), backup, link("ca.restore", theme.FolderOpenIcon(), s.openBackup), widget.NewSeparator(), n.settings)
	n.sidebar = newThemedCard(panel, 0, 12, 12, container.NewVScroll(menu))
	s.root.refreshSigning = func() {
		if len(s.CAs)+len(s.Pending) == 0 {
			backup.Hide()
		} else {
			backup.Show()
		}
		if s.signingView.manage {
			title.SetText(c.T("ca.manage"))
			view.Objects = []fyne.CanvasObject{s.authorities()}
			n.selectSection(n.signing)
		} else {
			title.SetText(c.T("ca.clusters"))
			view.Objects = []fyne.CanvasObject{s.clusters()}
			n.selectSection(n.current)
		}
		view.Refresh()
		scroll.Refresh()
	}
	s.root.refreshSigning()
	c.setHomeContent(container.New(n, n.dock, pad(14, 12, c.main)))
}
