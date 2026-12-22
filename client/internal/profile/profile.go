// Package profile combines node deployments with local network settings.
package profile

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"gopkg.d7z.net/waysplice/client/internal/i18n"
	"gopkg.d7z.net/waysplice/client/internal/workspace"
	"gopkg.d7z.net/waysplice/internal/keyfile"
	"gopkg.d7z.net/waysplice/pki"
	"gopkg.d7z.net/waysplice/service"
)

type Record struct {
	ID, Name   string
	revision   [32]byte
	Profile    service.Profile
	DNS        DNS
	CSR        []byte
	Base, Info service.ProfileInfo
}

func NewRequest(name, algorithm, password string) (Record, error) {
	name = strings.TrimSpace(name)
	if !workspace.ValidDisplayName(name) {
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
	secret, err := pki.EncodeKeyPEM(key, password)
	if err != nil {
		return Record{}, err
	}
	return Record{
		Name:    name,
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

// SamePEM ignores line ending differences between files and the clipboard.
func SamePEM(a, b []byte) bool {
	if bytes.Equal(a, b) {
		return true
	}
	normalize := func(data []byte) []byte {
		return bytes.ReplaceAll(bytes.TrimSpace(data), []byte("\r\n"), []byte("\n"))
	}
	return bytes.Equal(normalize(a), normalize(b))
}

func SameChains(a, b service.Profile) bool {
	return SamePEM(a.Node, b.Node) && SamePEM(a.Grant, b.Grant)
}

func (r Record) useLocalCredentials(p *service.Profile) error {
	if p.Key != nil {
		if name := p.MissingFile(); name != "" {
			return i18n.Problem{Code: "error.missing", Value: name}
		}
		if !SamePEM(p.Key, r.Profile.Key) {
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
	p, err := service.ReadProfile(in)
	if err != nil {
		return Record{}, err
	}
	return ImportProfile(ctx, *p, previous)
}

// ImportProfile applies the same checks to local issuance and portable files.
func ImportProfile(ctx context.Context, p service.Profile, previous *Record) (Record, error) {
	var rec Record
	if previous != nil {
		if err := previous.useLocalCredentials(&p); err != nil {
			return Record{}, err
		}
		rec.ID, rec.Name, rec.revision = previous.ID, previous.Name, previous.revision
	}
	rec.Profile = p
	replacing := previous != nil && len(previous.CSR) == 0
	if replacing {
		if len(p.Config) != 0 && !bytes.Equal(p.Config, previous.Profile.Config) {
			baseline, err := (service.Profile{Config: previous.Profile.Config}).ExportTemplate(nil)
			if err != nil {
				return Record{}, err
			}
			incoming, err := p.ExportTemplate(nil)
			if err != nil {
				return Record{}, err
			}
			if !bytes.Equal(incoming, baseline) {
				return Record{}, i18n.Problem{Code: "error.configChanged"}
			}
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
		rec.Name = rec.Info.Member.Network
	} else if len(previous.CSR) > 0 {
		if previous.RequestFingerprint() != rec.Info.Member.ID.String() {
			return Record{}, i18n.Problem{Code: "error.keyMismatch"}
		}
	} else {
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
	p, err := service.ReadProfile(in)
	if err != nil {
		return Record{}, err
	}
	return r.UpdateProfile(ctx, *p)
}

// UpdateProfile merges an independently verified deployment with local choices.
func (r Record) UpdateProfile(ctx context.Context, p service.Profile) (Record, error) {
	if err := r.useLocalCredentials(&p); err != nil {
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
	base, err := inspectProfile(ctx, &p)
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
	previous, incoming := r.Differences(r.Imported()), next.Differences(next.Imported())
	for _, category := range categories {
		if category == Firewall && r.Profile.DisableFirewall && r.Profile.Firewall != nil {
			continue // Keep dormant rules available for re-enabling.
		}
		if !slices.Contains(previous, category) || !slices.Contains(incoming, category) {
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

func (r Record) Locked() bool { return keyfile.Encrypted(r.Profile.Key) }

// Unlock returns a session-owned key. The stored profile retains the original PEM.
func (r Record) Unlock(ctx context.Context, password string) ([]byte, error) {
	key, err := pki.ParseKeyPEM(r.Profile.Key, password)
	if err != nil {
		return nil, err
	}
	p := r.Deployment()
	p.Key, err = pki.EncodeKeyPEM(key, "")
	if err != nil {
		return nil, err
	}
	if _, err = service.InspectProfile(ctx, p); err != nil {
		clear(p.Key)
		return nil, err
	}
	return p.Key, nil
}

// Locked profiles still need authenticated public metadata, including when
// expired certificates are being replaced. The session checks the key at unlock.
func inspectProfile(ctx context.Context, p *service.Profile) (service.ProfileInfo, error) {
	var info service.ProfileInfo
	if !keyfile.Encrypted(p.Key) {
		return service.InspectProfile(ctx, p)
	}
	if err := pki.ValidateEncryptedKeyPEM(p.Key); err != nil {
		return info, err
	}
	grants, err := pki.ParseCertificatesPEM(p.Grant)
	if err != nil || len(grants) < 2 {
		return info, errors.New("grant requires a cluster CA")
	}
	ca := grants[len(grants)-1]
	cluster, err := pki.ReadClusterCA(ca)
	if err != nil {
		return info, err
	}
	member, err := pki.ReadIdentity(grants[0])
	if err != nil {
		return info, err
	}
	if err = ctx.Err(); err != nil {
		return info, err
	}
	return service.InspectTemplate(p, cluster, member)
}
