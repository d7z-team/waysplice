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
	"gopkg.d7z.net/waysplice/internal/limits"
	"gopkg.d7z.net/waysplice/pki"

	"go.yaml.in/yaml/v3"
)

type caMetadata struct {
	Name string
	CRL  []string `yaml:",omitempty"`
	OCSP []string `yaml:",omitempty"`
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

func (v *Vault) encodeFiles() (workspace.Files, error) {
	files := workspace.Files{}
	dirs := make(map[string]string, len(v.CAs))
	used := map[string]bool{}
	ids := slices.Sorted(maps.Keys(v.CAs))
	for _, id := range ids {
		a := v.CAs[id]
		if len(a.Chain) == 0 || id != a.ID() {
			return nil, zip.ErrFormat
		}
		if err := a.checkMetadata(); err != nil {
			return nil, err
		}
		if a.directory != "" {
			name := strings.ToLower(a.directory)
			if used[name] || !workspace.ValidComponent(a.directory) {
				return nil, zip.ErrFormat
			}
			used[name] = true
			dirs[id] = a.directory
		}
	}
	for _, id := range ids {
		a := v.CAs[id]
		if dirs[id] == "" {
			dirs[id] = workspace.Unique(a.Name, used)
		}
		meta, err := yaml.Marshal(caMetadata{Name: a.Name, CRL: a.CRL, OCSP: a.OCSP})
		if err != nil {
			return nil, err
		}
		dir := dirs[id] + "/"
		files[dir+"ca.yml"] = meta
		files[dir+"ca.pem"] = pki.EncodeCertificatesPEM(a.Chain)
		if len(a.Key) > 0 {
			files[dir+"ca.key"] = a.Key
		}
		if len(a.Config) > 0 {
			files[dir+"node.yml"] = a.Config
		}
	}
	for _, r := range v.History {
		if err := r.checkReferences(v.CAs); err != nil {
			return nil, err
		}
		ca := dirs[cmp.Or(r.GrantID, r.IdentityID)]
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

func (v *Vault) Backup() ([]byte, error) {
	files, err := v.encodeFiles()
	if err != nil {
		return nil, err
	}
	archive := workspace.Files{}
	archive.Add("authorities", files)
	return limits.Backup.WriteZIP(archive)
}

func ReadBackup(data []byte) (*Vault, error) {
	files, err := workspace.Unzip(data)
	if err != nil {
		return nil, err
	}
	cas := files.Sub("authorities")
	if len(cas) != len(files) {
		return nil, zip.ErrFormat
	}
	return ReadFiles(cas)
}

func ReadFiles(files workspace.Files) (*Vault, error) {
	v := &Vault{CAs: map[string]Authority{}}
	dirs, err := files.Directories()
	if err != nil {
		return nil, err
	}
	var records []Record
	for _, dir := range slices.Sorted(maps.Keys(dirs)) {
		sub := dirs[dir]
		var meta caMetadata
		if err := workspace.Decode(sub["ca.yml"], &meta); err != nil {
			return nil, fmt.Errorf("%s/ca.yml: %w", dir, err)
		}
		chain, err := pki.ParseCertificatesPEM(sub["ca.pem"])
		if err != nil {
			return nil, err
		}
		// Expired CAs still authenticate records issued during their validity.
		at := chain[0].NotBefore
		for _, cert := range chain {
			if cert.NotBefore.After(at) {
				at = cert.NotBefore
			}
		}
		a, err := ParseAuthority(chain, at)
		if err != nil {
			return nil, err
		}
		a.Name, a.CRL, a.OCSP, a.directory = meta.Name, meta.CRL, meta.OCSP, dir
		a.Key, a.Config = sub["ca.key"], sub["node.yml"]
		if err = a.checkMetadata(); err != nil {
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
		for _, key := range []string{"ca.yml", "ca.pem", "ca.key", "node.yml"} {
			delete(sub, key)
		}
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
