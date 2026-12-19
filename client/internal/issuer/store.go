package issuer

import (
	"archive/zip"
	"bytes"
	"cmp"
	"crypto/sha256"
	"fmt"
	"maps"
	"path/filepath"
	"slices"

	"gopkg.d7z.net/waysplice/client/internal/profile"
	"gopkg.d7z.net/waysplice/client/internal/workspace"
	"gopkg.d7z.net/waysplice/pki"
)

type Vault struct {
	CAs     map[string]Authority
	History []Record
}

// Restore validates imported material before adding it. Existing networks
// keep their entire allocation history, even if a backup is older.
func (dst *Vault) Restore(src *Vault, passwords map[string]string) error {
	v := &Vault{CAs: maps.Clone(dst.CAs), History: slices.Clone(dst.History)}
	for id, a := range src.CAs {
		if len(a.Chain) == 0 || id != a.ID() {
			return zip.ErrFormat
		}
		if len(a.Key) > 0 {
			pass := cmp.Or(passwords[id], passwords[""])
			key, err := pki.ParseKeyPEM(a.Key, pass)
			if err != nil || !pki.MatchesKey(key, a.Chain[0]) {
				return fmt.Errorf("%s: invalid signing key or password", a.Name)
			}
		}
		a.directory = ""
		if old, ok := v.CAs[id]; ok {
			a.directory = old.directory
			if old.Role == Cluster || len(old.Key) > 0 && len(a.Key) > 0 && !bytes.Equal(old.Key, a.Key) {
				return fmt.Errorf("%s: conflicting issuer backup", old.Name)
			}
			if len(old.Key) > 0 {
				continue
			}
		}
		if err := v.checkDelegation(a); err != nil {
			return err
		}
		v.CAs[id] = a
	}
	for _, r := range src.History {
		if err := v.addRecord(r); err != nil {
			return err
		}
	}
	*dst = *v
	return nil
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

type Store struct{ profile.Store }

func (s Store) Load() (*Vault, error) {
	return s.Update(nil)
}

// Update holds the workspace lock from the allocation check through publication.
func (s Store) Update(change func(*Vault) error) (*Vault, error) {
	var v *Vault
	err := workspace.WithLock(s.Dir, func() error {
		files, err := workspace.Read(filepath.Join(s.Dir, "authorities"))
		if err != nil {
			return err
		}
		v, err = ReadFiles(files)
		if err != nil || change == nil {
			return err
		}
		if err = change(v); err != nil {
			return err
		}
		updated, err := v.encodeFiles()
		if err != nil {
			return err
		}
		before, after := workspace.Files{}, workspace.Files{}
		before.Add("authorities", files)
		after.Add("authorities", updated)
		return workspace.Commit(s.Dir, before, after)
	})
	if err != nil {
		return nil, err
	}
	return v, nil
}
