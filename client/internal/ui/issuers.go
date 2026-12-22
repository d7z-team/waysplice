package ui

import (
	"bytes"
	"cmp"
	"errors"
	"io"
	"maps"
	"slices"
	"strings"
	"time"

	"gopkg.d7z.net/waysplice/client/internal/issuer"
	"gopkg.d7z.net/waysplice/client/internal/workspace"
	"gopkg.d7z.net/waysplice/internal/keyfile"
	"gopkg.d7z.net/waysplice/internal/limits"
	"gopkg.d7z.net/waysplice/pki"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
)

type signing struct {
	*client
	*issuer.Vault
	order      []string
	nameCounts map[caNameKey]int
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
	for _, a := range v.CAs {
		counts[caNameKey{a.Role, a.Name}]++
	}
	return signing{client: c, Vault: v, order: ids, nameCounts: counts}
}

func (c *client) openSigning() {
	if c.busy {
		return
	}
	c.setBusy(true)
	go func() {
		v, err := (issuer.Store{Dir: c.store.Dir}).Load()
		fyne.Do(func() {
			c.setBusy(false)
			if err != nil {
				c.details(c.T("error.load"), bodyText(c.Explain(err)))
				return
			}
			s := newSigning(c, v)
			s.home()
		})
	}()
}

func (s *signing) commit(change func(*issuer.Vault) error, done func()) {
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
	}
	go func() {
		v, err := (issuer.Store{Dir: s.store.Dir}).Update(change)
		fyne.Do(func() {
			if err != nil {
				s.saveFailed(err)
				return
			}
			*s = newSigning(s.client, v)
			s.setBusy(false)
			s.popPages(nil)
			s.home()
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
		label += " · " + s.caRole(a.Role)
	}
	if s.nameCounts[caNameKey{a.Role, a.Name}] > 1 {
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
	if !time.Now().Before(a.Expires()) {
		status += " · " + s.T("ca.expired")
	}
	if len(a.Key) == 0 {
		status += " · " + s.T("ca.public")
	}
	return status
}

func (s *signing) home() {
	children := make(map[string][]string)
	var grants []string
	now := time.Now()
	for _, id := range s.order {
		a := s.CAs[id]
		parent := a.ParentID()
		children[parent] = append(children[parent], id)
		if (a.Role == issuer.Cluster || a.Role == issuer.Site) && a.CanSign(now) {
			grants = append(grants, id)
		}
	}

	body := container.NewVBox()
	add := action(s.T("ca.newRoot"), theme.ContentAddIcon(), func() { s.createCA(issuer.Authority{}, issuer.Root) })
	imp := action(s.T("ca.import"), theme.FolderOpenIcon(), func() { s.readFile(limits.CertificateFile, s.importCA) })
	if len(grants) > 0 {
		member := action(s.T("ca.enroll"), theme.AccountIcon(), func() { s.addMember(grants) })
		member.Importance = widget.HighImportance
		body.Add(member)
	} else {
		add.Importance = widget.HighImportance
	}
	body.Add(container.New(&actionLayout{equal: true}, add, imp))
	if len(s.CAs) == 0 {
		body.Add(bodyText(s.T("ca.empty")))
	} else if len(grants) == 0 {
		body.Add(bodyText(s.T("ca.noGrant")))
	}
	var branch func(*fyne.Container, string)
	branch = func(list *fyne.Container, id string) {
		a := s.CAs[id]
		icon := theme.DocumentIcon()
		switch a.Role {
		case issuer.Root:
			icon = theme.HomeIcon()
		case issuer.Identity:
			icon = theme.AccountIcon()
		case issuer.Cluster:
			icon = theme.GridIcon()
		}
		row := newRowButton(s.caLabel(a, false), icon, func() { s.authority(a) }).withLabel(bodyText(s.caStatus(a)))
		inset := dp(16) * float32(min(5, len(a.Chain)-1))
		list.Add(container.New(layout.NewCustomPaddedLayout(0, 0, inset, 0), row))
		for _, child := range children[id] {
			branch(list, child)
		}
	}
	for _, root := range children[""] {
		list := container.NewVBox()
		branch(list, root)
		body.Add(card(panel, list))
	}
	body.Add(action(s.T("ca.inspect"), theme.SearchIcon(), func() {
		prompt := inputPrompt{title: s.T("ca.inspect"), failure: "ca.inspectFailed"}
		chooseInput(s.client, prompt, issuer.Inspect, func(item issuer.Inspection) error { s.inspect(item); return nil })
	}))
	if len(s.CAs) > 0 {
		body.Add(action(s.T("ca.backup"), theme.DocumentSaveIcon(), func() {
			s.confirm(s.T("ca.backupWarning"), s.T("ca.backup"), func() {
				s.prepareExport("waysplice-ca.zip", true, s.Backup)
			})
		}))
	}
	body.Add(action(s.T("ca.restore"), theme.FolderOpenIcon(), func() {
		openFile(s.client, inputPrompt{title: s.T("ca.restore")}, func(r io.Reader) (*issuer.Vault, error) {
			data, err := limits.Backup.Read(r)
			if err != nil {
				return nil, err
			}
			defer clear(data)
			return issuer.ReadBackup(data)
		}, s.restore)
	}))
	s.openPage(s.T("ca.title"), body, false)
}

func (s *signing) authority(a issuer.Authority) {
	id := a.ID()
	box := container.NewVBox(wrappedHeading(s.caStatus(a)))
	if parent := a.ParentID(); parent != "" {
		box.Add(kvRow(s.T("ca.parent"), bodyText(s.caLabel(s.CAs[parent], true))))
	}
	if a.ClusterID != "" {
		box.Add(kvRow(s.T("network.title"), bodyText(a.Plan().Network())))
		box.Add(kvRow(s.T("ca.prefixes"), monoText(addressLines(a.Ranges()))))
	}
	box.Add(kvRow(s.T("ca.expires"), bodyText(a.Expires().Local().Format(time.DateOnly))))
	body := container.NewVBox(card(panel, box))
	if a.CanSign(time.Now()) {
		var children []issuer.Role
		var base issuer.Record
		switch a.Role {
		case issuer.Root:
			children = []issuer.Role{issuer.Cluster, issuer.Identity}
			base.IdentityID = id
		case issuer.Identity:
			children = []issuer.Role{issuer.Identity}
			base.IdentityID = id
		case issuer.Cluster, issuer.Site:
			children = []issuer.Role{issuer.Site}
			base.ClusterID, base.GrantID = a.ClusterID, id
		}
		title := s.issuanceTitle(base)
		sign := action(title, theme.DocumentCreateIcon(), func() {
			s.openPage(title, container.NewVBox(bodyText(s.caLabel(a, true)), s.requestSources(base)), false)
		})
		if a.Role != issuer.Root {
			sign.Importance = widget.HighImportance
			body.Add(sign)
		}
		if a.RemainingDepth() != 0 {
			for _, role := range children {
				body.Add(action(s.T("ca.child", s.T("ca."+string(role))), theme.ContentAddIcon(), func() { s.createCA(a, role) }))
			}
		}
		if a.Role == issuer.Root {
			body.Add(widget.NewAccordion(widget.NewAccordionItem(s.T("ca.advancedActions"), sign)))
		}
	}
	if a.Role == issuer.Cluster {
		body.Add(action(s.T("ca.template"), theme.DocumentCreateIcon(), func() { s.template(a, pki.Identity{}, a.Config, nil) }))
		body.Add(action(s.T("ca.reserve"), theme.ContentAddIcon(), func() { s.reserve(a) }))
	}
	if history := s.history(a); history != nil {
		body.Add(history)
	}
	var more *rowButton
	more = newRowButton(s.T("ca.actions"), theme.MoreVerticalIcon(), func() { s.authorityMenu(more, a) })
	s.openPage(s.caLabel(a, false), body, false, more)
}

func (s *signing) history(a issuer.Authority) fyne.CanvasObject {
	id := a.ID()
	var records []issuer.Record
	for _, r := range slices.Backward(s.History) {
		if a.Role == issuer.Cluster && r.ClusterID == id || r.IdentityID == id || r.GrantID == id {
			records = append(records, r)
		}
	}
	if len(records) == 0 {
		return nil
	}
	search := newFormEntry()
	search.SetPlaceHolder(s.T("ca.search"))
	list := container.NewVBox()
	search.OnChanged = func(text string) {
		var rows []fyne.CanvasObject
		query := strings.ToLower(strings.TrimSpace(text))
		for _, r := range records {
			addresses := ""
			if r.GrantID != "" {
				addresses = r.Member.IPv4.String() + "\n" + r.Member.IPv6.String()
			}
			if !strings.Contains(strings.ToLower(r.Name+" "+addresses+" "+strings.Join(r.Member.Groups, " ")+" "+r.Member.ID.String()), query) {
				continue
			}
			subtitle := r.Issued.Local().Format(time.DateOnly)
			if len(r.CSR) == 0 {
				subtitle = s.T("ca.reserved")
			} else if time.Now().After(r.Expires) {
				subtitle = s.T("ca.expired")
			}
			rows = append(rows, newRowButton(r.Name+" · "+subtitle, theme.HistoryIcon(), func() { s.showRecord(r, false) }).withLabel(monoText(addresses)))
		}
		if len(rows) == 0 {
			rows = append(rows, bodyText(s.T("label.none")))
		}
		list.Objects = rows
		list.Refresh()
	}
	search.OnChanged("")
	return container.NewVBox(heading(s.T("ca.history")), search, list)
}

func (s *signing) authorityMenu(anchor fyne.CanvasObject, a issuer.Authority) {
	if s.busy {
		return
	}
	id := a.ID()
	items := []*fyne.MenuItem{
		fyne.NewMenuItemWithIcon(s.T("action.details"), theme.InfoIcon(), func() { s.inspect(issuer.Inspection{CA: a.Chain}) }),
		fyne.NewMenuItemWithIcon(s.T("ca.chain"), theme.DocumentSaveIcon(), func() {
			s.saveFile(workspace.PortableName(a.Name)+".pem", pki.EncodeCertificatesPEM(a.Chain), false)
		}),
	}
	if len(a.Key) > 0 {
		items = append(items,
			fyne.NewMenuItemWithIcon(s.T("ca.exportKey"), theme.DocumentSaveIcon(), func() {
				s.saveFile(workspace.PortableName(a.Name)+".key", bytes.Clone(a.Key), true)
			}),
			fyne.NewMenuItemWithIcon(s.T("ca.passwordChange"), theme.LoginIcon(), func() { s.keyForm(a, false) }),
			fyne.NewMenuItemWithIcon(s.T("ca.removeKey"), theme.ContentRemoveIcon(), func() {
				s.confirm(s.T("ca.removeKeyWarning", a.Name), s.T("ca.removeKey"), func() {
					s.editCA(a, func(next *issuer.Authority) error { next.Key = nil; return nil })
				})
			}))
	} else {
		items = append(items, fyne.NewMenuItemWithIcon(s.T("ca.addKey"), theme.FolderOpenIcon(), func() { s.keyForm(a, true) }))
	}
	items = append(items, fyne.NewMenuItemSeparator(), fyne.NewMenuItemWithIcon(s.T("network.rename"), theme.DocumentCreateIcon(), func() {
		name := entryWithText(a.Name)
		e := s.edit(s.T("network.rename"), name)
		s.validateNetworkName(name, e.submit, a.Name)
		e.watch(name)
		e.submit.OnTapped = func() {
			value := strings.TrimSpace(name.Text)
			s.editCA(a, func(next *issuer.Authority) error { next.Name = value; return nil })
		}
	}), fyne.NewMenuItemWithIcon(s.T("action.delete"), theme.DeleteIcon(), func() {
		warning := s.T("ca.delete", a.Name)
		if a.Role == issuer.Cluster {
			warning = s.T("ca.deleteCluster", a.Name)
			for _, childID := range s.order {
				child := s.CAs[childID]
				if child.Role == issuer.Site && child.ClusterID == id {
					warning += "\n" + s.T("ca.site") + " · " + child.Name
				}
			}
		}
		s.confirm(warning, s.T("action.delete"), func() { s.commit(func(v *issuer.Vault) error { return v.Remove(id) }, nil) })
	}))
	s.showMenu(anchor, items, false)
}

func (s *signing) editCA(a issuer.Authority, change func(*issuer.Authority) error) {
	s.commit(func(v *issuer.Vault) error {
		next, ok := v.CAs[a.ID()]
		if !ok || !slices.Equal(a.Key, next.Key) {
			return errors.New("CA changed on disk")
		}
		if err := change(&next); err != nil {
			return err
		}
		v.CAs[a.ID()] = next
		return nil
	}, func() { s.authority(s.CAs[a.ID()]) })
}

func secretField(label string) *formEntry {
	entry := newFormEntry()
	entry.Password = true
	entry.SetPlaceHolder(label)
	return entry
}

func (s *signing) importCA(data []byte) error {
	chain, err := pki.ParseCertificatesPEM(data)
	if err != nil {
		return err
	}
	a, err := issuer.ParseAuthority(chain, time.Now())
	if err != nil {
		return err
	}
	if old, ok := s.CAs[a.ID()]; ok && len(old.Key) > 0 {
		return errors.New(s.T("error.duplicate"))
	}
	s.keyForm(a, true)
	return nil
}

func (s *signing) keyForm(a issuer.Authority, importing bool) {
	_, exists := s.CAs[a.ID()]
	title := s.T("ca.passwordChange")
	if exists {
		a = s.CAs[a.ID()]
	}
	body := container.NewVBox(wrappedHeading(a.Name), bodyText(s.caRole(a.Role)))
	if importing {
		body.Add(s.fingerprint(s.T("identity.root"), a.RootID()))
		if a.Role != issuer.Root {
			body.Add(s.fingerprint("X.509", a.ID()))
		}
	}
	old := secretField(s.T("ca.password"))
	pass := secretField(s.T("ca.newPass"))
	var key []byte
	if importing {
		title = s.T("ca.import")
		if exists {
			title = s.T("ca.addKey")
		}
		selected := bodyText("")
		body.Add(action(s.T("ca.addKey"), theme.FolderOpenIcon(), func() {
			s.readFile(limits.KeyFile, func(data []byte) error {
				clear(key)
				key = data
				selected.SetText(s.T("ca.keyReady"))
				if keyfile.Encrypted(data) {
					old.Show()
					pass.SetPlaceHolder(s.T("ca.different"))
				} else {
					old.Hide()
					old.SetText("")
					pass.SetPlaceHolder(s.T("ca.newPass"))
				}
				pass.Show()
				return nil
			})
		}))
		body.Add(selected)
		old.Hide()
		pass.Hide()
	} else {
		key = a.Key
	}
	body.Add(old)
	body.Add(pass)
	var crl, ocsp *valueList
	if importing {
		crl, ocsp = s.revocationFields(body, a)
	}
	e := s.edit(title, body)
	if importing {
		e.watch(old, pass, crl, ocsp)
		changed := e.dirty
		e.dirty = func() bool { return len(key) > 0 || changed() }
	} else {
		e.watch(old, pass)
	}
	e.submit.OnTapped = func() {
		if importing && exists && len(key) == 0 {
			e.fail(s.T("ca.addKey"))
			return
		}
		before, after := old.Text, pass.Text
		old.SetText("")
		pass.SetText("")
		if !importing {
			s.editCA(a, func(next *issuer.Authority) error { return next.SetKey(key, before, after) })
			return
		}
		next := a
		next.CRL, next.OCSP = crl.values(), ocsp.values()
		secret := key
		s.commit(func(v *issuer.Vault) error {
			if len(secret) > 0 {
				if err := next.SetKey(secret, before, cmp.Or(after, before)); err != nil {
					return err
				}
			}
			return v.Import(next)
		}, func() { clear(secret); s.authority(s.CAs[a.ID()]) })
	}
}

func (s *signing) restore(archive *issuer.Vault) error {
	body := container.NewVBox()
	common := secretField(s.T("ca.password"))
	entries := map[string]*formEntry{}
	backup := newSigning(s.client, archive)
	for _, id := range backup.order {
		a := archive.CAs[id]
		body.Add(bodyText(backup.caLabel(a, true)))
		if a.Role == issuer.Root {
			body.Add(s.fingerprint(s.T("identity.root"), a.ID()))
		}
		if len(a.Key) > 0 {
			field := secretField(s.T("ca.different"))
			entries[id] = field
			body.Add(field)
		}
	}
	if len(entries) > 0 {
		body.Objects = append([]fyne.CanvasObject{common}, body.Objects...)
	}
	e := s.edit(s.T("ca.restore"), body)
	e.submit.SetText(s.T("import.confirm"))
	e.submit.OnTapped = func() {
		passwords := map[string]string{"": common.Text}
		common.SetText("")
		for id, entry := range entries {
			passwords[id] = entry.Text
			entry.SetText("")
		}
		s.commit(func(v *issuer.Vault) error { return v.Restore(archive, passwords) }, nil)
	}
	return nil
}

func (s *signing) reserve(a issuer.Authority) {
	name, ip4, ip6 := newFormEntry(), newFormEntry(), newFormEntry()
	name.SetPlaceHolder(s.T("ca.name"))
	ip4.SetPlaceHolder("IPv4")
	ip6.SetPlaceHolder("IPv6")
	e := s.edit(s.T("ca.reserve"), container.NewVBox(name, ip4, ip6))
	e.watch(name, ip4, ip6)
	e.submit.OnTapped = func() {
		pair, err := memberAddresses(ip4, ip6)
		if err != nil {
			e.fail(s.Explain(err))
			return
		}
		label := strings.TrimSpace(name.Text)
		s.commit(func(v *issuer.Vault) error { return v.Reserve(a.ID(), label, pair) }, func() { s.authority(s.CAs[a.ID()]) })
	}
}
