package issuer

import (
	"archive/zip"
	"bytes"
	"cmp"
	"fmt"
	"maps"
	"slices"

	"gopkg.d7z.net/waysplice/client/internal/workspace"
	"gopkg.d7z.net/waysplice/internal/limits"
	"gopkg.d7z.net/waysplice/pki"
)

func (v Vault) Backup() ([]byte, error) {
	v.CAs = maps.Clone(v.CAs)
	if err := v.assignDirectories(); err != nil {
		return nil, err
	}
	if err := v.validateTemplates(); err != nil {
		return nil, err
	}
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
	return ReadBackupFiles(cas)
}

func ReadBackupFiles(files workspace.Files) (*Vault, error) {
	v, err := decodeFiles(files)
	if err != nil {
		return nil, err
	}
	if err = v.validateTemplates(); err != nil {
		return nil, err
	}
	return v, nil
}

// Restore validates imported material before adding it. Existing networks
// keep their entire allocation history, even if a backup is older.
func (dst *Vault) Restore(src *Vault, passwords map[string]string) error {
	v := &Vault{CAs: maps.Clone(dst.CAs), History: slices.Clone(dst.History), Pending: make(map[string]PendingCA)}
	maps.Copy(v.Pending, dst.Pending)
	for id, pending := range src.Pending {
		if _, ok := v.Pending[id]; ok {
			return fmt.Errorf("%s: duplicate CA request", id)
		}
		if err := pending.unlock(cmp.Or(passwords[id], passwords[""])); err != nil {
			return err
		}
		v.Pending[id] = pending
	}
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
			if len(old.Key) == 0 {
				old.Key = a.Key
				v.CAs[id] = old
			}
			continue
		}
		a.Directory = ""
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
