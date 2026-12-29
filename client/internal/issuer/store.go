package issuer

import (
	"errors"
	"os"
	"path/filepath"

	"gopkg.d7z.net/waysplice/client/internal/workspace"
	"gopkg.d7z.net/waysplice/internal/limits"
	"gopkg.d7z.net/waysplice/pki"
)

type Vault struct {
	CAs     map[string]Authority
	Pending map[string]PendingCA
	History []Record
}

type Store struct{ Dir string }

func (s Store) Load() (*Vault, error) {
	return s.Update(nil)
}

// FindCertificate locates an optional verification pin without loading signing
// keys or validating unrelated issuance histories.
func (s Store) FindCertificate(id string) (string, error) {
	var file string
	err := workspace.WithLock(s.Dir, func() error {
		dir := filepath.Join(s.Dir, "authorities")
		entries, err := os.ReadDir(dir)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		for _, entry := range entries {
			if !entry.IsDir() || !workspace.ValidComponent(entry.Name()) {
				continue
			}
			path := filepath.Join(dir, entry.Name(), "ca.pem")
			if info, err := os.Lstat(path); err != nil || !info.Mode().IsRegular() {
				continue
			}
			data, err := limits.CertificateFile.ReadFile(path)
			if err != nil {
				continue
			}
			if chain, err := pki.ParseCertificatesPEM(data); err == nil && Fingerprint(chain[0]) == id {
				file = "authorities/" + entry.Name() + "/ca.pem"
				break
			}
		}
		return nil
	})
	return file, err
}

// Update holds the workspace lock from the allocation check through publication.
func (s Store) Update(change func(*Vault) error) (*Vault, error) {
	var v *Vault
	err := workspace.WithLock(s.Dir, func() error {
		files, err := workspace.Read(filepath.Join(s.Dir, "authorities"))
		if err != nil {
			return err
		}
		v, err = decodeFiles(files)
		if err != nil || change == nil {
			return err
		}
		if err = change(v); err != nil {
			return err
		}
		if err := v.assignDirectories(); err != nil {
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
