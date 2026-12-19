package issuer

import (
	"archive/zip"
	"bytes"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"slices"

	"gopkg.d7z.net/waysplice/internal/keyfile"
	"gopkg.d7z.net/waysplice/internal/limits"
)

const (
	manifestPath = "issuers.json"
	caPath       = "ca/%s.der"
	keyPath      = "keys/%s.pem"
	configPath   = "configs/%s.yml"
	csrPath      = "requests/%s.der"
	leafPath     = "certificates/%s.der"
)

type authorityEntry struct {
	Name, Parent, Key, Config string
	CRL, OCSP                 []string
}

type historyEntry struct {
	Record
	Request, Identity, Authorization, Template string
}

type manifest struct {
	CAs     map[string]authorityEntry
	History []historyEntry
}

func (v *Vault) Backup() ([]byte, error) {
	index := manifest{CAs: make(map[string]authorityEntry, len(v.CAs)), History: make([]historyEntry, len(v.History))}
	files := make(map[string][]byte)
	put := func(pattern string, data []byte) string {
		if len(data) == 0 {
			return ""
		}
		hash := digest(data)
		files[fmt.Sprintf(pattern, hash)] = data
		return hash
	}
	for id, a := range v.CAs {
		if len(a.Chain) == 0 || id != put(caPath, a.Chain[0].Raw) {
			return nil, zip.ErrFormat
		}
		if len(a.Key) > 0 {
			if _, err := keyfile.Decode(a.Key, "ENCRYPTED PRIVATE KEY"); err != nil {
				return nil, err
			}
		}
		index.CAs[id] = authorityEntry{Name: a.Name, Parent: a.ParentID(), Key: put(keyPath, a.Key), Config: put(configPath, a.Config), CRL: a.CRL, OCSP: a.OCSP}
	}
	for i, r := range v.History {
		entry := historyEntry{Record: r, Request: put(csrPath, r.CSR), Template: put(configPath, r.Config)}
		if r.Node != nil {
			entry.Identity = put(leafPath, r.Node.Raw)
		}
		if r.Grant != nil {
			entry.Authorization = put(leafPath, r.Grant.Raw)
		}
		index.History[i] = entry
	}
	data, err := json.Marshal(index)
	if err != nil {
		return nil, err
	}
	files[manifestPath] = data
	return limits.Backup.WriteZIP(files)
}

type backupReader struct {
	files  map[string]*zip.File
	loaded map[string][]byte
	total  int
}

func (b *backupReader) read(pattern, hash string) ([]byte, error) {
	if hash == "" {
		return nil, nil
	}
	path := fmt.Sprintf(pattern, hash)
	if data, ok := b.loaded[path]; ok {
		return data, nil
	}
	file := b.files[path]
	if file == nil {
		return nil, zip.ErrFormat
	}
	data, err := limits.Backup.ReadEntry(file, b.total)
	if err != nil {
		return nil, err
	}
	if digest(data) != hash {
		return nil, zip.ErrFormat
	}
	b.total += len(data)
	b.loaded[path] = data
	return data, nil
}

func ReadBackup(data []byte) (*Vault, error) {
	if err := limits.Backup.Check(len(data)); err != nil {
		return nil, err
	}
	z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, err
	}
	b := backupReader{files: make(map[string]*zip.File, len(z.File)), loaded: make(map[string][]byte)}
	for _, file := range z.File {
		if b.files[file.Name] != nil || !file.Mode().IsRegular() {
			return nil, zip.ErrFormat
		}
		b.files[file.Name] = file
	}
	if b.files[manifestPath] == nil {
		return nil, zip.ErrFormat
	}
	raw, err := limits.Backup.ReadEntry(b.files[manifestPath], 0)
	if err != nil {
		return nil, err
	}
	b.total = len(raw)
	var index manifest
	if err := json.Unmarshal(raw, &index); err != nil || index.CAs == nil {
		return nil, zip.ErrFormat
	}
	cas, err := b.authorities(index.CAs)
	if err != nil {
		return nil, err
	}
	v := &Vault{CAs: cas, History: make([]Record, len(index.History))}
	for i, entry := range index.History {
		r := entry.Record
		if r.CSR, err = b.read(csrPath, entry.Request); err != nil {
			return nil, err
		}
		if r.Config, err = b.read(configPath, entry.Template); err != nil {
			return nil, err
		}
		if r.Node, err = b.leaf(entry.Identity); err != nil {
			return nil, err
		}
		if r.Grant, err = b.leaf(entry.Authorization); err != nil {
			return nil, err
		}
		if err := r.checkReferences(cas); err != nil {
			return nil, err
		}
		v.History[i] = r
	}
	if len(b.loaded)+1 != len(b.files) {
		return nil, zip.ErrFormat
	}
	return v, nil
}

func (b *backupReader) leaf(hash string) (*x509.Certificate, error) {
	data, err := b.read(leafPath, hash)
	if err != nil || data == nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(data)
	if err != nil || leaf.IsCA {
		return nil, zip.ErrFormat
	}
	return leaf, nil
}

func (b *backupReader) authorities(entries map[string]authorityEntry) (map[string]Authority, error) {
	certs := make(map[string]*x509.Certificate, len(entries))
	for id := range entries {
		raw, err := b.read(caPath, id)
		if err != nil {
			return nil, err
		}
		cert, err := x509.ParseCertificate(raw)
		if err != nil {
			return nil, zip.ErrFormat
		}
		certs[id] = cert
	}
	cas := make(map[string]Authority, len(entries))
	for id, meta := range entries {
		var chain []*x509.Certificate
		// Expired issuers still authenticate historical records.
		at := certs[id].NotBefore
		for parent := id; parent != ""; parent = entries[parent].Parent {
			cert := certs[parent]
			if cert == nil || slices.Contains(chain, cert) {
				return nil, zip.ErrFormat
			}
			chain = append(chain, cert)
			if cert.NotBefore.After(at) {
				at = cert.NotBefore
			}
		}
		a, err := ParseAuthority(chain, at)
		if err != nil {
			return nil, err
		}
		a.Name, a.CRL, a.OCSP = meta.Name, meta.CRL, meta.OCSP
		if a.Key, err = b.read(keyPath, meta.Key); err != nil {
			return nil, err
		}
		if a.Config, err = b.read(configPath, meta.Config); err != nil {
			return nil, err
		}
		if err := a.checkMetadata(); err != nil {
			return nil, err
		}
		cas[id] = a
	}
	return cas, nil
}
