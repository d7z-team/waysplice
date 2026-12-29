package issuer

import (
	"archive/zip"
	"cmp"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"gopkg.d7z.net/waysplice/client/internal/workspace"
	"gopkg.d7z.net/waysplice/pki"

	"go.yaml.in/yaml/v3"
)

type caMetadata struct {
	Name            string
	DefaultTemplate string   `yaml:"default_template,omitempty"`
	CRL             []string `yaml:",omitempty"`
	OCSP            []string `yaml:",omitempty"`
}

type recordMetadata struct {
	Name       string
	IdentityID string         `yaml:"identity_id,omitempty"`
	Previous   string         `yaml:",omitempty"`
	Addresses  *pki.Addresses `yaml:",omitempty"`
	Issued     time.Time      `yaml:",omitempty"`
}

func (r Record) storageID() string {
	if len(r.CSR) == 0 {
		return r.Member.IPv4.String()
	}
	return r.ID()
}

func (v *Vault) assignDirectories() error {
	used := make(map[string]bool, len(v.CAs)+len(v.Pending))
	for dir := range v.Pending {
		used[strings.ToLower(dir)] = true
	}
	for _, a := range v.CAs {
		if a.Directory != "" {
			name := strings.ToLower(a.Directory)
			if used[name] || !workspace.ValidComponent(a.Directory) {
				return zip.ErrFormat
			}
			used[name] = true
		}
	}
	for _, id := range slices.Sorted(maps.Keys(v.CAs)) {
		a := v.CAs[id]
		if a.Directory == "" {
			a.Directory = workspace.Unique(a.Name, used)
			v.CAs[id] = a
		}
	}
	return nil
}

func (v *Vault) encodeFiles() (workspace.Files, error) {
	files := workspace.Files{}
	for dir, pending := range v.Pending {
		files[dir+"/ca.csr"] = pending.PEM()
		files[dir+"/ca.key"] = pending.Key
	}
	for id, a := range v.CAs {
		if len(a.Chain) == 0 || id != a.ID() {
			return nil, zip.ErrFormat
		}
		if err := a.checkMetadata(); err != nil {
			return nil, err
		}
		meta, err := yaml.Marshal(caMetadata{Name: a.Name, DefaultTemplate: a.DefaultTemplate, CRL: a.CRL, OCSP: a.OCSP})
		if err != nil {
			return nil, err
		}
		dir := a.Directory + "/"
		files[dir+"ca.yml"] = meta
		files[dir+"ca.pem"] = pki.EncodeCertificatesPEM(a.Chain)
		if len(a.Key) > 0 {
			files[dir+"ca.key"] = a.Key
		}
		for name, data := range a.Templates {
			if data != nil {
				files[dir+"templates/"+name+".yml"] = data
			}
		}
	}
	for _, r := range v.History {
		if err := r.checkReferences(v.CAs); err != nil {
			return nil, err
		}
		ca := v.CAs[cmp.Or(r.GrantID, r.IdentityID)].Directory
		m := recordMetadata{Name: r.Name, Previous: r.Previous}
		if len(r.CSR) == 0 {
			m.Addresses, m.Issued = &r.Member.Addresses, r.Issued
		} else if r.Node != nil && r.Grant != nil {
			m.IdentityID = r.IdentityID
		}
		dir := ca + "/records/" + r.storageID() + "/"
		data, err := yaml.Marshal(m)
		if err != nil {
			return nil, err
		}
		files[dir+"record.yml"] = data
		if len(r.CSR) > 0 {
			files[dir+"node.csr"] = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: r.CSR})
		}
		if len(r.Config) > 0 {
			files[dir+"node.yml"] = r.Config
		}
		if r.Node != nil {
			files[dir+"node.pem"] = pki.EncodeCertificatesPEM([]*x509.Certificate{r.Node})
		}
		if r.Grant != nil {
			files[dir+"grant.pem"] = pki.EncodeCertificatesPEM([]*x509.Certificate{r.Grant})
		}
	}
	return files, nil
}

// Keep malformed templates accessible for repair in the local editor.
// Backups and deployments validate the contents before use.
func decodeFiles(files workspace.Files) (*Vault, error) {
	v := &Vault{CAs: map[string]Authority{}, Pending: map[string]PendingCA{}}
	dirs, err := files.Directories()
	if err != nil {
		return nil, err
	}
	var records []Record
	for _, dir := range slices.Sorted(maps.Keys(dirs)) {
		sub := dirs[dir]
		if sub["ca.csr"] != nil {
			csr, err := ParseCSR(sub["ca.csr"])
			if err != nil {
				return nil, err
			}
			pending := PendingCA{CSR: csr, Key: sub["ca.key"]}
			if len(sub) != 2 || dir != pending.Directory() || !workspace.ValidDisplayName(csr.Subject.CommonName) {
				return nil, zip.ErrFormat
			}
			if err := pki.ValidateEncryptedKeyPEM(pending.Key); err != nil {
				return nil, err
			}
			v.Pending[dir] = pending
			continue
		}
		a, err := readAuthority(dir, sub)
		if err != nil {
			return nil, err
		}
		if err = v.checkDelegation(a); err != nil {
			return nil, err
		}
		if _, ok := v.CAs[a.ID()]; ok {
			return nil, zip.ErrFormat
		}
		v.CAs[a.ID()] = a
		history := sub.Sub("records")
		if len(sub) != len(history) {
			return nil, zip.ErrFormat
		}
		entries, err := history.Directories()
		if err != nil {
			return nil, err
		}
		for _, id := range slices.Sorted(maps.Keys(entries)) {
			r, err := readRecord(a, id, entries[id])
			if err != nil {
				return nil, fmt.Errorf("%s/records/%s: %w", dir, id, err)
			}
			records = append(records, r)
		}
	}
	for _, a := range v.CAs {
		if id := a.ParentID(); id != "" && !slices.EqualFunc(v.CAs[id].Chain, a.Chain[1:], (*x509.Certificate).Equal) {
			return nil, fmt.Errorf("missing parent for %s", a.Name)
		}
	}
	// Several replacements can share the same certificate timestamp.
	slices.SortStableFunc(records, func(a, b Record) int { return a.Issued.Compare(b.Issued) })
	issued := map[string]bool{}
	for len(records) > 0 {
		waiting := records[:0]
		for _, r := range records {
			if r.Previous != "" && !issued[r.Previous] {
				waiting = append(waiting, r)
				continue
			}
			if err := v.addRecord(r); err != nil {
				return nil, err
			}
			issued[r.ID()] = true
		}
		if len(waiting) == len(records) {
			return nil, zip.ErrFormat
		}
		records = waiting
	}
	return v, nil
}

// readAuthority consumes the CA files, leaving only the issuance history.
func readAuthority(dir string, files workspace.Files) (Authority, error) {
	var meta caMetadata
	if err := workspace.Decode(files["ca.yml"], &meta); err != nil {
		return Authority{}, fmt.Errorf("%s/ca.yml: %w", dir, err)
	}
	chain, err := pki.ParseCertificatesPEM(files["ca.pem"])
	if err != nil {
		return Authority{}, fmt.Errorf("%s/ca.pem: %w", dir, err)
	}
	// Expired CAs still authenticate records issued during their validity.
	at := chain[0].NotBefore
	for _, cert := range chain[1:] {
		if cert.NotBefore.After(at) {
			at = cert.NotBefore
		}
	}
	a, err := ParseAuthority(chain, at)
	if err != nil {
		return Authority{}, err
	}
	a.Name, a.CRL, a.OCSP, a.Directory = meta.Name, meta.CRL, meta.OCSP, dir
	a.Key, a.DefaultTemplate = files["ca.key"], meta.DefaultTemplate
	delete(files, "ca.yml")
	delete(files, "ca.pem")
	delete(files, "ca.key")
	if legacy, ok := files["node.yml"]; ok {
		if a.DefaultTemplate != "" {
			return Authority{}, zip.ErrFormat
		}
		a.DefaultTemplate = "default"
		a.Templates = map[string][]byte{"default": legacy}
		delete(files, "node.yml")
	} else if a.Role == Cluster && a.DefaultTemplate != "" {
		// A missing default remains editable, but must not be written back as an empty file.
		a.Templates = map[string][]byte{a.DefaultTemplate: nil}
		for path, data := range files {
			file, ok := strings.CutPrefix(path, "templates/")
			if !ok {
				continue
			}
			name, ok := strings.CutSuffix(file, ".yml")
			if !ok {
				return Authority{}, zip.ErrFormat
			}
			a.Templates[name] = data
			delete(files, path)
		}
	}
	if err = a.checkMetadata(); err != nil {
		return Authority{}, fmt.Errorf("%s/ca.yml: %w", dir, err)
	}
	return a, nil
}

func readRecord(a Authority, id string, files workspace.Files) (Record, error) {
	var meta recordMetadata
	if err := workspace.Decode(files["record.yml"], &meta); err != nil {
		return Record{}, err
	}
	r := Record{Name: meta.Name, Previous: meta.Previous, Config: files["node.yml"], ClusterID: a.ClusterID}
	if a.ClusterID == "" {
		if meta.IdentityID != "" {
			return r, zip.ErrFormat
		}
		r.IdentityID = a.ID()
	} else {
		r.GrantID, r.IdentityID = a.ID(), meta.IdentityID
	}
	if len(files) == 1 && meta.Addresses != nil {
		r.Member.Addresses, r.Issued = *meta.Addresses, meta.Issued
		if id != r.Member.IPv4.String() {
			return r, zip.ErrFormat
		}
		return r, nil
	}
	if meta.Addresses != nil || !meta.Issued.IsZero() {
		return r, zip.ErrFormat
	}
	r.CSR = files["node.csr"]
	delete(files, "record.yml")
	delete(files, "node.csr")
	delete(files, "node.yml")
	for name, data := range files {
		chain, err := pki.ParseCertificatesPEM(data)
		if err != nil || len(chain) != 1 {
			return r, zip.ErrFormat
		}
		cert := chain[0]
		switch name {
		case "node.pem":
			r.Node = cert
		case "grant.pem":
			r.Grant = cert
			r.Member, err = pki.ReadIdentity(cert)
			if err != nil {
				return r, err
			}
		default:
			return r, zip.ErrFormat
		}
		r.Issued, r.Expires = cert.NotBefore, cert.NotAfter
	}
	if r.Grant == nil && r.Node != nil {
		r.Member.ID = sha256.Sum256(r.Node.RawSubjectPublicKeyInfo)
	}
	if id != r.ID() {
		return r, zip.ErrFormat
	}
	return r, nil
}

func (v *Vault) addRecord(r Record) error {
	if len(r.CSR) == 0 {
		if err := r.checkReferences(v.CAs); err != nil {
			return err
		}
	} else {
		csr, err := pki.ParseCSR(r.CSR)
		if err != nil || sha256.Sum256(csr.RawSubjectPublicKeyInfo) != r.Member.ID {
			return zip.ErrFormat
		}
		r.CSR = csr.Raw
		if err := r.verify(v); err != nil {
			return err
		}
	}
	if err := v.checkRecord(r); err != nil {
		return err
	}
	v.History = append(v.History, r)
	return nil
}
