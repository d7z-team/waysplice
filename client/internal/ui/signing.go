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

func (s *signing) home() {
	var more *rowButton
	more = newRowButton(s.T("ca.tools"), theme.MoreVerticalIcon(), func() {
		items := []*fyne.MenuItem{fyne.NewMenuItemWithIcon(s.T("ca.inspect"), theme.SearchIcon(), func() {
			prompt := inputPrompt{title: s.T("ca.inspect"), failure: "ca.inspectFailed"}
			chooseInput(s.client, prompt, issuer.Inspect, func(item issuer.Inspection) error { s.inspect(item); return nil })
		})}
		if len(s.CAs) > 0 {
			items = append(items, fyne.NewMenuItemWithIcon(s.T("ca.backup"), theme.DocumentSaveIcon(), func() {
				s.confirm(s.T("ca.backupWarning"), s.T("ca.backup"), func() { s.prepareExport("waysplice-ca.zip", true, s.Backup) })
			}))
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
