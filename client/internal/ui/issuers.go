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
			s := &signing{c, v}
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
			s.Vault = v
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
	openFile(s.client, s.T("action.open"), nil, limit.Read, use)
}

func authorities(v *issuer.Vault) []issuer.Authority {
	return slices.SortedFunc(maps.Values(v.CAs), func(a, b issuer.Authority) int {
		if order := strings.Compare(a.Name, b.Name); order != 0 {
			return order
		}
		return strings.Compare(a.ID(), b.ID())
	})
}

func (s *signing) caStatus(a issuer.Authority) string {
	status := s.T("ca." + string(a.Role))
	if !time.Now().Before(a.Expires()) {
		status += " · " + s.T("ca.expired")
	}
	if len(a.Key) == 0 {
		status += " · " + s.T("ca.public")
	}
	return status
}

func (s *signing) home() {
	add := action(s.T("ca.newRoot"), theme.ContentAddIcon(), func() { s.createCA(issuer.Authority{}, issuer.Root) })
	add.Importance = widget.HighImportance
	imp := action(s.T("ca.import"), theme.FolderOpenIcon(), func() { s.readFile(limits.CertificateFile, s.importCA) })
	body := container.NewVBox(container.New(&actionLayout{}, add, imp))
	children := make(map[string][]issuer.Authority)
	for _, a := range authorities(s.Vault) {
		parent := a.ParentID()
		children[parent] = append(children[parent], a)
	}
	var branch func(*fyne.Container, issuer.Authority)
	branch = func(list *fyne.Container, a issuer.Authority) {
		icon := theme.DocumentIcon()
		switch a.Role {
		case issuer.Root:
			icon = theme.HomeIcon()
		case issuer.Identity:
			icon = theme.AccountIcon()
		case issuer.Cluster:
			icon = theme.GridIcon()
		}
		row := newRowButton(a.Name, icon, func() { s.authority(a) }).withLabel(bodyText(s.caStatus(a)))
		inset := dp(16) * float32(min(5, len(a.Chain)-1))
		list.Add(container.New(layout.NewCustomPaddedLayout(0, 0, inset, 0), row))
		for _, child := range children[a.ID()] {
			branch(list, child)
		}
	}
	for _, root := range children[""] {
		list := container.NewVBox()
		branch(list, root)
		body.Add(card(panel, list))
	}
	if len(s.CAs) == 0 {
		body.Add(bodyText(s.T("ca.empty")))
	}
	body.Add(action(s.T("ca.inspect"), theme.SearchIcon(), func() {
		chooseInput(s.client, s.T("ca.inspect"), nil, func(r io.Reader) (issuer.Inspection, error) {
			data, err := limits.CertificateFile.Read(r)
			if err != nil {
				return issuer.Inspection{}, err
			}
			return issuer.Inspect(data)
		}, func(item issuer.Inspection) error { s.inspect(item); return nil })
	}))
	if len(s.CAs) > 0 {
		body.Add(action(s.T("ca.backup"), theme.DocumentSaveIcon(), func() {
			s.confirm(s.T("ca.backupWarning"), s.T("ca.backup"), func() {
				s.prepareExport("waysplice-ca.zip", true, s.Backup)
			})
		}))
	}
	body.Add(action(s.T("ca.restore"), theme.FolderOpenIcon(), func() {
		openFile(s.client, s.T("ca.restore"), nil, func(r io.Reader) (*issuer.Vault, error) {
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

func (s *signing) identitySigners(a issuer.Authority) []issuer.Authority {
	now, root := time.Now(), a.RootID()
	var signers []issuer.Authority
	for _, ca := range authorities(s.Vault) {
		if ca.Role == issuer.Identity && ca.RootID() == root && ca.CanSign(now) {
			signers = append(signers, ca)
		}
	}
	if ca := s.CAs[root]; ca.CanSign(now) {
		signers = append(signers, ca)
	}
	return signers
}

func (s *signing) authority(a issuer.Authority) {
	id := a.ID()
	box := container.NewVBox(heading(s.caStatus(a)))
	if parent := a.ParentID(); parent != "" {
		box.Add(bodyText(s.T("ca.parent", s.CAs[parent].Name)))
	}
	if a.ClusterID != "" {
		box.Add(kvRow(s.T("network.title"), bodyText(a.Plan().Network())))
		box.Add(kvRow(s.T("ca.prefixes"), monoText(addressLines(a.Ranges()))))
	}
	box.Add(kvRow(s.T("ca.expires"), bodyText(a.Expires().Local().Format(time.DateOnly))))
	body := container.NewVBox(card(panel, box))
	if a.CanSign(time.Now()) {
		var single *widget.Button
		if a.ClusterID != "" {
			base := issuer.Record{ClusterID: a.ClusterID, GrantID: id}
			signers := s.identitySigners(a)
			if len(signers) > 0 {
				sign := action(s.T("ca.enroll"), theme.AccountIcon(), func() {
					member := base
					member.IdentityID = signers[0].ID()
					member.Config = s.CAs[a.ClusterID].Config
					s.enroll(member)
				})
				sign.Importance = widget.HighImportance
				body.Add(sign)
			} else {
				body.Add(bodyText(s.T("ca.missing")))
			}
			single = action(s.T("ca.grantOnly"), theme.DocumentCreateIcon(), func() { s.enroll(base) })
		} else {
			single = action(s.T("ca.nodeOnly"), theme.DocumentCreateIcon(), func() { s.enroll(issuer.Record{IdentityID: id}) })
		}
		if a.RemainingDepth() != 0 {
			children := []issuer.Role{issuer.Site}
			switch a.Role {
			case issuer.Root:
				children = []issuer.Role{issuer.Cluster, issuer.Identity}
			case issuer.Identity:
				children = []issuer.Role{issuer.Identity}
			}
			for _, role := range children {
				body.Add(action(s.T("ca.child", s.T("ca."+string(role))), theme.ContentAddIcon(), func() { s.createCA(a, role) }))
			}
		}
		body.Add(widget.NewAccordion(widget.NewAccordionItem(s.T("ca.advancedActions"), single)))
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
	s.openPage(a.Name, body, false, more)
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
			rows = append(rows, newRowButton(r.Name+" · "+subtitle, theme.HistoryIcon(), func() { s.record(r) }).withLabel(monoText(addresses)))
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
			for _, child := range authorities(s.Vault) {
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
	body := container.NewVBox(heading(a.Name), bodyText(s.T("ca."+string(a.Role))))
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
				if bytes.HasPrefix(data, []byte("-----BEGIN ENCRYPTED PRIVATE KEY-----")) {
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
	for _, a := range authorities(archive) {
		body.Add(bodyText(a.Name + " · " + s.T("ca."+string(a.Role))))
		if a.Role == issuer.Root {
			body.Add(s.fingerprint(s.T("identity.root"), a.ID()))
		}
		if len(a.Key) > 0 {
			field := secretField(s.T("ca.different"))
			entries[a.ID()] = field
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
