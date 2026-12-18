package revocation

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"gopkg.d7z.net/waysplice/internal/atomicfile"
	"gopkg.d7z.net/waysplice/pki"
)

type diskResponse struct {
	Header http.Header
	Fresh  time.Time
}
type diskEvidence struct {
	DER       []byte
	Withdrawn map[string]bool
	Responses map[string]diskResponse
}

func (s *cacheEntry) updateStatus() {
	s.status.NextUpdate = s.list.until
	s.status.State = "valid"
	if s.list.number != nil {
		s.status.Number = s.list.number.String()
		s.status.Entries = len(s.list.revoked)
	} else if s.list.revoked[s.status.Serial] {
		s.status.State = "revoked"
	}
}

// stateFor runs under v.mu. Restored evidence is always verified against the current issuer.
func (v *Verifier) stateFor(src source) (*cacheEntry, error) {
	now := time.Now()
	if s := v.entries[src.key]; s != nil {
		s.used = now
		if src.issuer.NotAfter.After(s.validUntil) {
			s.validUntil = src.issuer.NotAfter
		}
		return s, nil
	}
	if len(v.entries) >= 2048 && !v.evictIdle(now) {
		return nil, errCapacity
	}
	s := &cacheEntry{
		key: src.key, used: now, validUntil: src.issuer.NotAfter, responses: make(map[string]responseMetadata),
		status: Status{Issuer: fmt.Sprintf("%x", sha256.Sum256(src.issuer.Raw)), Protocol: "CRL", State: "unknown"},
	}
	if src.cert != nil {
		s.status.Protocol = "OCSP"
		s.status.Serial = src.cert.SerialNumber.String()
	}
	if v.cacheDir != "" {
		if err := v.restore(s, src); err != nil {
			return nil, err
		}
	}
	v.entries[src.key] = s
	return s, nil
}

func (v *Verifier) restore(s *cacheEntry, src source) error {
	path := filepath.Join(v.cacheDir, hex.EncodeToString(s.key[:])+".json")
	file, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	var disk diskEvidence
	if err := json.NewDecoder(io.LimitReader(file, 96<<20)).Decode(&disk); err != nil {
		return err
	}
	if src.cert == nil {
		crl, err := pki.ParseFullCRL(disk.DER, src.issuer)
		if err != nil {
			return err
		}
		s.list = cacheList(crl)
	} else {
		s.list, err = parseOCSP(disk.DER, src)
		if err != nil {
			return err
		}
	}
	if s.list.issued.After(time.Now()) {
		return errors.New("future revocation evidence")
	}
	s.list.remember(disk.Withdrawn)
	if !v.hasCapacity(s, s.list) {
		return errCapacity
	}
	for point, entry := range disk.Responses {
		s.responses[point] = responseMetadata{url: point, header: entry.Header, fresh: entry.Fresh}
		s.status.URL = point
	}
	s.updateStatus()
	return nil
}

func (v *Verifier) persist(s *cacheEntry, list *evidence) error {
	if v.cacheDir == "" {
		return nil
	}
	disk := diskEvidence{DER: list.der, Withdrawn: list.revoked, Responses: make(map[string]diskResponse)}
	for point, entry := range s.responses {
		disk.Responses[point] = diskResponse{Header: entry.header, Fresh: entry.fresh}
	}
	data, err := json.Marshal(disk)
	if err != nil {
		return err
	}
	return atomicfile.Write(filepath.Join(v.cacheDir, hex.EncodeToString(s.key[:])+".json"), data)
}

func cacheList(list *x509.RevocationList) *evidence {
	next := &evidence{
		der:             bytes.Clone(list.Raw),
		evidenceVersion: evidenceVersion{issued: list.ThisUpdate, number: list.Number, hash: sha256.Sum256(list.Raw)},
		until:           list.NextUpdate,
		size:            len(list.Raw), revoked: make(map[string]bool, len(list.RevokedCertificateEntries)),
	}
	for _, entry := range list.RevokedCertificateEntries {
		next.revoked[entry.SerialNumber.String()] = true
	}
	for serial := range next.revoked {
		next.size += len(serial) + 64
	}
	return next
}

func (list *evidence) remember(withdrawals map[string]bool) {
	for serial := range withdrawals {
		if !list.revoked[serial] {
			list.revoked[serial] = true
			list.size += len(serial) + 64
		}
	}
}
