package ui

import (
	"context"

	"gopkg.d7z.net/waysplice/client/internal/issuer"
	"gopkg.d7z.net/waysplice/client/internal/profile"
	"gopkg.d7z.net/waysplice/client/internal/workspace"
	"gopkg.d7z.net/waysplice/pki"
	"gopkg.d7z.net/waysplice/service"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
)

func (s *signing) delivery(r issuer.Record, requestID string) *fyne.Container {
	item := r.Inspection(s.Vault)
	body := container.NewVBox(wrappedHeading(r.Name))
	if r.Grant != nil {
		cluster := s.CAs[r.ClusterID]
		body.Add(bodyText(s.caLabel(cluster, false) + " · " + cluster.Plan().Network()))
	}
	if r.Node != nil && r.Grant != nil {
		name := workspace.PortableName(r.Name)
		signed := item.Profile()
		replacement := service.Profile{Node: signed.Node, Grant: signed.Grant}
		if local := s.localRecipient(r, signed, requestID); local != nil {
			if s.signingOnly {
				body.Add(action(s.T("ca.exportLocal"), theme.DocumentSaveIcon(), func() {
					readInput(s.client, "import.failed", func() (profile.Record, error) {
						return profile.ImportProfile(context.Background(), signed, local)
					}, func(rec profile.Record) error {
						s.exportProfile(rec, false)
						return nil
					})
				}))
			} else if len(local.CSR) > 0 {
				enroll := action(s.T("ca.importLocal"), theme.LoginIcon(), func() { s.previewImport(signed, local, false) })
				enroll.Importance = widget.HighImportance
				body.Add(enroll)
				body.Add(action(s.T("ca.later"), theme.NavigateBackIcon(), func() { s.popPages(s.page.parent) }))
			} else {
				body.Add(action(s.T("action.replace"), theme.LoginIcon(), func() { s.previewImport(replacement, local, false) }))
				body.Add(action(s.T("action.update"), theme.LoginIcon(), func() { s.previewImport(signed, local, true) }))
			}
		}
		if r.Previous != "" {
			body.Add(card(panel, s.publicYAML(s.T("ca.replacement"), name+"-certs", replacement.ExportSigned)))
		}
		body.Add(card(panel, s.publicYAML(s.T("ca.signed"), name, signed.ExportSigned)))
		body.Add(bodyText(s.T("ca.handoff")))
		body.Add(s.fingerprint(s.T("identity.root"), s.CAs[r.ClusterID].RootID()))
	} else {
		filename, chain := "node.pem", item.Node
		if r.Grant != nil {
			filename, chain = "grant.pem", item.Grant
		}
		body.Add(heading(filename))
		body.Add(s.copyAndExport(s.T("action.copy"), s.T("ca.chain"), filename, func() string { return string(pki.EncodeCertificatesPEM(chain)) }))
		if r.Node != nil {
			root := s.CAs[s.CAs[r.IdentityID].RootID()]
			body.Add(heading("root.pem"))
			body.Add(s.copyAndExport(s.T("action.copy"), s.T("action.save"), "root.pem", func() string { return string(pki.EncodeCertificatesPEM(root.Chain)) }))
			body.Add(s.fingerprint(s.T("identity.root"), root.ID()))
		} else if len(r.Config) > 0 {
			body.Add(s.publicYAML("node.yml", "node", func() ([]byte, error) { return r.Config, nil }))
		}
	}
	return body
}

func (c *client) localResults(pending profile.Record) {
	c.loadSigning(func(s *signing) {
		fingerprint := pending.RequestFingerprint()
		rows := container.NewVBox()
		for _, r := range s.current {
			if r.Node != nil && r.Grant != nil && r.Member.ID.String() == fingerprint {
				a := s.CAs[r.ClusterID]
				newRowButton(s.caLabel(a, false), theme.GridIcon(), func() { s.previewImport(r.Inspection(s.Vault).Profile(), &pending, false) }).addSummaryTo(rows, s.clusterLabel(a))
			}
		}
		if len(rows.Objects) == 0 {
			rows.Add(bodyText(c.T("ca.noResult")))
		}
		c.openPage(c.T("ca.localResults"), rows, false)
	})
}

func (s *signing) localRecipient(r issuer.Record, signed service.Profile, requestID string) *profile.Record {
	if s.Latest(r).ID() != r.ID() {
		return nil
	}
	fingerprint := r.Member.ID.String()
	for i := range s.records {
		local := &s.records[i]
		if len(local.CSR) > 0 {
			if (requestID == "" || local.ID == requestID) && local.RequestFingerprint() == fingerprint {
				return local
			}
			continue
		}
		if r.Previous != "" && local.Info.Member.ID == r.Member.ID && local.Info.Cluster == r.ClusterID &&
			!profile.SameChains(local.Profile, signed) {
			return local
		}
	}
	return nil
}
