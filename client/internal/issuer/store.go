package issuer

import (
	"archive/zip"
	"bytes"
	"cmp"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"

	"gopkg.d7z.net/waysplice/client/internal/profile"
	"gopkg.d7z.net/waysplice/internal/atomicfile"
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
		if old, ok := v.CAs[id]; ok {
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
		if len(r.CSR) == 0 {
			if err := r.checkReferences(v.CAs); err != nil {
				return err
			}
		} else {
			csr, err := pki.ParseCSR(r.CSR)
			if err != nil || sha256.Sum256(csr.RawSubjectPublicKeyInfo) != r.Member.ID {
				return zip.ErrFormat
			}
			if err := r.verify(v); err != nil {
				return err
			}
		}
		if err := v.checkRecord(r); err != nil {
			return err
		}
		v.History = append(v.History, r)
	}
	*dst = *v
	return nil
}

type Store struct{ profile.Store }

func (s Store) Load() (*Vault, error) {
	data, err := os.ReadFile(filepath.Join(s.Dir, "issuers.dat"))
	if errors.Is(err, os.ErrNotExist) {
		return &Vault{CAs: make(map[string]Authority)}, nil
	}
	if err != nil {
		return nil, err
	}
	if s.Unprotect != nil {
		data, err = s.Unprotect(data)
		if err != nil {
			return nil, err
		}
	}
	defer clear(data)
	return ReadBackup(data)
}

// Guard the read-modify-write cycle across desktop instances. The lock
// lives on a separate inode because the vault is replaced atomically.
func (s Store) Update(change func(*Vault) error) (*Vault, error) {
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return nil, err
	}
	lock, err := os.OpenFile(filepath.Join(s.Dir, "issuers.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	defer func() { _ = lock.Close() }()
	if err = lockFile(lock); err != nil {
		return nil, err
	}
	v, err := s.Load()
	if err != nil {
		return nil, err
	}
	if err = change(v); err != nil {
		return nil, err
	}
	data, err := v.Backup()
	if err != nil {
		return nil, err
	}
	defer clear(data)
	if s.Protect != nil {
		data, err = s.Protect(data)
		if err != nil {
			return nil, err
		}
	}
	if err = atomicfile.Write(filepath.Join(s.Dir, "issuers.dat"), data); err != nil {
		return nil, err
	}
	return v, nil
}
