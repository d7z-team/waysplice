// Package profile stores portable network deployments as private, atomic records.
package profile

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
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

type Record struct {
	ID, Name   string
	Profile    service.Profile
	DNS        DNS
	CSR        []byte
	Base, Info service.ProfileInfo `json:"-"`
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

func (r Record) RequestFingerprint() string {
	if len(r.CSR) == 0 {
		return ""
	}
	csr, err := pki.ParseCSR(r.CSR)
	if err != nil {
		return ""
	}
	return fmt.Sprintf("%x", sha256.Sum256(csr.RawSubjectPublicKeyInfo))
}

func readProfile(in io.Reader) (*service.Profile, error) {
	p, err := service.ReadProfile(in)
	switch {
	case errors.Is(err, zip.ErrFormat), errors.Is(err, zip.ErrChecksum):
		if file, ok := errors.AsType[*fs.PathError](err); ok {
			return nil, i18n.Problem{Code: "error.archiveFile", Value: file.Path}
		}
		return nil, i18n.Problem{Code: "error.archive"}
	default:
		return p, err
	}
}

func (r Record) complete(p *service.Profile) error {
	if p.Key != nil {
		if name := p.MissingFile(); name != "" {
			return i18n.Problem{Code: "error.missing", Value: name}
		}
		if !bytes.Equal(p.Key, r.Profile.Key) {
			return i18n.Problem{Code: "error.keyChanged"}
		}
	}
	p.Key = r.Profile.Key
	if p.Root == nil {
		p.Root = r.Profile.Root
	}
	return nil
}

// Import validates a new network, a signed request or a replacement for a known member.
func Import(ctx context.Context, in io.Reader, previous *Record) (Record, error) {
	p, err := readProfile(in)
	if err != nil {
		return Record{}, err
	}
	return ImportProfile(ctx, *p, previous)
}

// ImportProfile applies the same checks to local issuance and portable files.
func ImportProfile(ctx context.Context, p service.Profile, previous *Record) (Record, error) {
	var rec Record
	if previous != nil {
		if err := previous.complete(&p); err != nil {
			return Record{}, err
		}
		rec.ID, rec.Name = previous.ID, previous.Name
	}
	rec.Profile = p
	replacing := previous != nil && len(previous.CSR) == 0
	if replacing {
		if len(p.Config) != 0 && !bytes.Equal(p.Config, previous.Profile.Config) {
			return Record{}, i18n.Problem{Code: "error.configChanged"}
		}
		rec.DNS, rec.Profile = previous.DNS, previous.Profile
		rec.Profile.Node, rec.Profile.Grant, rec.Profile.Root = p.Node, p.Grant, p.Root
	}
	if name := rec.Profile.MissingFile(); name != "" {
		return Record{}, i18n.Problem{Code: "error.missing", Value: name}
	}
	if err := rec.Inspect(ctx); err != nil {
		return Record{}, err
	}
	if previous == nil {
		rec.ID, rec.Name = rand.Text(), rec.Info.Member.Network
	} else if replacing {
		if err := previous.checkIdentity(rec.Info); err != nil {
			return Record{}, err
		}
		rec.Profile.Root = previous.Profile.Root
	}
	return rec, nil
}

// Update reads a replacement deployment before the user resolves local conflicts.
// The imported baseline is verified independently of any local overrides.
func (r Record) Update(ctx context.Context, in io.Reader) (Record, error) {
	p, err := readProfile(in)
	if err != nil {
		return Record{}, err
	}
	if err := r.complete(p); err != nil {
		return Record{}, err
	}
	if len(p.Config) == 0 {
		return Record{}, i18n.Problem{Code: "error.missing", Value: "node.yml"}
	}
	if p.Node == nil && p.Grant == nil {
		p.Node, p.Grant = r.Profile.Node, r.Profile.Grant
	} else if p.Node == nil || p.Grant == nil {
		return Record{}, i18n.Problem{Code: "error.pair"}
	}
	base, err := service.InspectProfile(ctx, p)
	if err != nil {
		return Record{}, err
	}
	if err = r.checkIdentity(base); err != nil {
		return Record{}, err
	}
	next := r
	next.Base, next.Info = base, base
	next.Profile.Config, next.Profile.Node, next.Profile.Grant = p.Config, p.Node, p.Grant
	// Keep overrides only while they differ from both deployment baselines.
	previous, incoming := r.Imported(), next.Imported()
	for _, category := range categories {
		if category == Firewall && r.Profile.DisableFirewall && r.Profile.Firewall != nil {
			continue // Keep dormant rules available for re-enabling.
		}
		if !r.differs(category, &previous) || !next.differs(category, &incoming) {
			next.Restore(category)
		}
	}
	return next, nil
}

func (r Record) checkIdentity(next service.ProfileInfo) error {
	old := r.Info
	if old.Root != next.Root || old.Cluster != next.Cluster || old.Member.ID != next.Member.ID || old.Member.Addresses != next.Member.Addresses {
		return i18n.Problem{Code: "error.anchorChanged"}
	}
	return nil
}

func (s Store) Save(rec Record) error {
	name := strings.TrimSpace(rec.Name)
	if !ValidName(name) || !validID(rec.ID) {
		return i18n.Problem{Code: "error.identity"}
	}
	rec.Name = name
	rec.Profile = rec.portableProfile()
	if len(rec.CSR) == 0 {
		if err := rec.Deployment().CheckArchiveSize(); err != nil {
			return err
		}
	}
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
	csr, err := pki.ParseCSR(block.Bytes)
	if err != nil {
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
