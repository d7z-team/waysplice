// Package profile stores portable network deployments as private, atomic records.
package profile

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"

	"gopkg.d7z.net/waysplice/client/internal/i18n"
	"gopkg.d7z.net/waysplice/internal/atomicfile"
	"gopkg.d7z.net/waysplice/pki"
	"gopkg.d7z.net/waysplice/service"
)

const archiveLimit = 2 << 20

type Record struct {
	ID, Name string
	Profile  service.Profile
	DNS      DNS
	CSR      []byte
	Info     service.ProfileInfo `json:"-"`
}

type Store struct {
	Dir string
	// Protect and Unprotect are supplied by the platform vault.
	Protect, Unprotect func([]byte) ([]byte, error)
}

// ValidName checks a trimmed, local network display name.
func ValidName(name string) bool {
	return name != "" && utf8.ValidString(name) && utf8.RuneCountInString(name) <= 128 && strings.IndexFunc(name, unicode.IsControl) < 0
}

func NewRequest(name, algorithm string) (Record, error) {
	name = strings.TrimSpace(name)
	if !ValidName(name) {
		return Record{}, i18n.Problem{Code: "error.name"}
	}
	key, err := pki.GenerateKey(algorithm)
	if err != nil {
		return Record{}, err
	}
	csr, err := pki.CreateCSR(key, pkix.Name{})
	if err != nil {
		return Record{}, err
	}
	secret, err := pki.EncodeKeyPEM(key, "")
	if err != nil {
		return Record{}, err
	}
	return Record{
		ID: rand.Text(), Name: name,
		CSR:     pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr.Raw}),
		Profile: service.Profile{Key: secret},
	}, nil
}

func readArchive(in io.Reader, files map[string]*[]byte) error {
	raw, err := io.ReadAll(io.LimitReader(in, archiveLimit+1))
	if err != nil {
		return err
	}
	defer clear(raw)
	if len(raw) > archiveLimit {
		return i18n.Problem{Code: "error.archiveSize"}
	}
	archive, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return err
	}
	remaining := int64(archiveLimit)
	if len(archive.File) > len(files)+1 {
		return i18n.Problem{Code: "error.archiveCount"}
	}
	var directory bool
	for _, f := range archive.File {
		if f.Name == "pki/" && f.FileInfo().IsDir() && !directory {
			directory = true
			continue
		}
		dst := files[f.Name]
		if dst == nil || *dst != nil || !f.Mode().IsRegular() || f.UncompressedSize64 > uint64(remaining) {
			return i18n.Problem{Code: "error.archiveFile", Value: f.Name}
		}
		r, e := f.Open()
		if e != nil {
			return e
		}
		data, e := io.ReadAll(io.LimitReader(r, remaining+1))
		_ = r.Close()
		if e != nil {
			return e
		}
		remaining -= int64(len(data))
		if remaining < 0 || len(data) == 0 {
			return i18n.Problem{Code: "error.archive"}
		}
		*dst = data
	}
	return nil
}

// Import validates a new network, a signed request or a replacement for a known member.
func Import(ctx context.Context, in io.Reader, previous *Record) (Record, error) {
	var rec Record
	p := &rec.Profile
	files := map[string]*[]byte{
		"node.yml": &p.Config, "pki/root.pem": &p.Root, "pki/node.key": &p.Key,
		"pki/node.pem": &p.Node, "pki/grant.pem": &p.Grant,
	}
	if err := readArchive(in, files); err != nil {
		return Record{}, err
	}
	replacing := previous != nil && len(previous.CSR) == 0
	if previous != nil {
		rec.ID, rec.Name = previous.ID, previous.Name
		if len(p.Key) > 0 && !bytes.Equal(p.Key, previous.Profile.Key) {
			return Record{}, i18n.Problem{Code: "error.keyChanged"}
		}
		p.Key = previous.Profile.Key
		if replacing {
			if len(p.Config) != 0 && !bytes.Equal(p.Config, previous.Profile.Config) {
				return Record{}, i18n.Problem{Code: "error.configChanged"}
			}
			p.Config = previous.Profile.Config
			p.Mode, p.Forwards, rec.DNS = previous.Profile.Mode, previous.Profile.Forwards, previous.DNS
			if len(p.Root) == 0 {
				p.Root = previous.Profile.Root
			}
		}
	}
	for name, data := range files {
		if len(*data) == 0 {
			return Record{}, i18n.Problem{Code: "error.missing", Value: name}
		}
	}
	if err := rec.Inspect(ctx); err != nil {
		return Record{}, err
	}
	if previous == nil {
		rec.ID, rec.Name = rand.Text(), rec.Info.Member.Network
	} else if replacing {
		old, next := previous.Info, rec.Info
		if old.Root != next.Root || old.Cluster != next.Cluster || old.Member.ID != next.Member.ID || old.Member.Addresses != next.Member.Addresses {
			return Record{}, i18n.Problem{Code: "error.anchorChanged"}
		}
		p.Root = previous.Profile.Root
	}
	return rec, nil
}

func (s Store) Save(rec Record) error {
	name := strings.TrimSpace(rec.Name)
	if !ValidName(name) || !validID(rec.ID) {
		return i18n.Problem{Code: "error.identity"}
	}
	rec.Name = name
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	defer clear(raw)
	if s.Protect != nil {
		raw, err = s.Protect(raw)
		if err != nil {
			return err
		}
	}
	return atomicfile.Write(filepath.Join(s.Dir, rec.ID+".vpn"), raw)
}

func validID(id string) bool {
	return len(id) == 26 && strings.Trim(id, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") == ""
}

func (s Store) Delete(id string) error {
	if !validID(id) {
		return i18n.Problem{Code: "error.id"}
	}
	return os.Remove(filepath.Join(s.Dir, id+".vpn"))
}

func (s Store) Load(ctx context.Context) ([]Record, error) {
	entries, err := os.ReadDir(s.Dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var records []Record
	var issues []error
	for _, entry := range entries {
		id, ok := strings.CutSuffix(entry.Name(), ".vpn")
		if !ok || !validID(id) || !entry.Type().IsRegular() {
			continue
		}
		rec, e := s.read(ctx, id)
		if e != nil {
			issues = append(issues, fmt.Errorf("%s: %w", id, e))
			continue
		}
		records = append(records, rec)
	}
	return records, errors.Join(issues...)
}

func (s Store) read(ctx context.Context, id string) (Record, error) {
	var r Record
	raw, err := os.ReadFile(filepath.Join(s.Dir, id+".vpn"))
	if err != nil {
		return r, err
	}
	if s.Unprotect != nil {
		raw, err = s.Unprotect(raw)
		if err != nil {
			return r, err
		}
	}
	defer clear(raw)
	if err = json.Unmarshal(raw, &r); err != nil {
		return r, err
	}
	if r.ID != id || !ValidName(r.Name) {
		return r, i18n.Problem{Code: "error.identity"}
	}
	if len(r.CSR) == 0 {
		err = r.Inspect(ctx)
		return r, err
	}
	block, rest := pem.Decode(r.CSR)
	if block == nil || block.Type != "CERTIFICATE REQUEST" || len(rest) != 0 {
		return r, i18n.Problem{Code: "error.request"}
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil || csr.CheckSignature() != nil {
		return r, i18n.Problem{Code: "error.signature"}
	}
	key, err := pki.ParseKeyPEM(r.Profile.Key, "")
	if err != nil {
		return r, err
	}
	pub, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil || !bytes.Equal(pub, csr.RawSubjectPublicKeyInfo) {
		return r, i18n.Problem{Code: "error.keyMismatch"}
	}
	return r, nil
}
