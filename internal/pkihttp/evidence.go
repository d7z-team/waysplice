package pkihttp

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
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
	Local     bool
}

// Configure provisions trusted local sources and an optional durable evidence cache.
func (v *Verifier) Configure(local [][]byte, cacheDir string) error {
	var parsed [][]byte
	for _, der := range local {
		if bytes.HasPrefix(bytes.TrimSpace(der), []byte("-----BEGIN")) {
			block, rest := pem.Decode(der)
			if block == nil || block.Type != "X509 CRL" || len(bytes.TrimSpace(rest)) != 0 {
				return errors.New("expected one CRL")
			}
			der = block.Bytes
		}
		if _, err := x509.ParseRevocationList(der); err != nil {
			return err
		}
		parsed = append(parsed, bytes.Clone(der))
	}
	if cacheDir != "" {
		if err := os.MkdirAll(cacheDir, 0o700); err != nil {
			return err
		}
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	v.local = parsed
	for _, state := range v.issuers {
		state.loaded = false
	}
	v.cacheDir = cacheDir
	return nil
}

func (v *Verifier) loadEvidence(key [32]byte, issuer *x509.Certificate) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	s, err := v.stateForIssuer(key, issuer)
	if err != nil || s.loaded {
		return err
	}
	var disk diskEvidence
	if v.cacheDir != "" {
		data, err := os.ReadFile(filepath.Join(v.cacheDir, hex.EncodeToString(key[:])+".json"))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err == nil {
			if len(data) > 96<<20 {
				return pki.ErrCRLTooLarge
			}
			if err = json.Unmarshal(data, &disk); err != nil {
				return err
			}
		}
	}
	candidates := append([][]byte{disk.DER}, v.local...)
	for i, der := range candidates {
		if len(der) == 0 {
			continue
		}
		list, err := pki.ParseFullCRL(der, issuer)
		if err != nil {
			if i == 0 {
				return err
			}
			continue
		}
		next := cacheList(list)
		if s.list != nil && next.hash != s.list.hash && !next.supersedes(s.list.listVersion) {
			if i == 0 && next.number.Cmp(s.list.number) >= 0 {
				return errors.New("conflicting cached CRL")
			}
			continue
		}
		if floor := s.uncommitted; floor != nil && next.hash != floor.hash && !next.supersedes(*floor) {
			continue
		}
		if list.ThisUpdate.After(time.Now()) {
			return errors.New("CRL is from the future")
		}
		next.remember(disk.Withdrawn)
		if s.list != nil {
			next.remember(s.list.revoked)
		}
		s.list = next
		s.status.Number = list.Number.String()
		s.status.NextUpdate = list.NextUpdate
		s.status.Entries = len(next.revoked)
		s.status.State = "valid"
		if i == 0 {
			s.uncommitted = nil
		}
		s.local = i > 0 || disk.Local
		if s.local {
			s.status.URL = "local"
		} else {
			for point, entry := range disk.Responses {
				if _, exists := s.responses[point]; !exists {
					s.responses[point] = CRLCache{url: point, header: entry.Header, fresh: entry.Fresh}
				}
			}
		}
	}
	if s.list != nil && s.local {
		if err := v.persist(s, s.list, "local", CRLCache{}); err != nil {
			return err
		}
		if floor := s.uncommitted; floor != nil && (s.list.hash == floor.hash || s.list.supersedes(*floor)) {
			s.uncommitted = nil
		}
	}
	s.loaded = true
	return nil
}

func (v *Verifier) persist(s *issuerState, list *cachedList, point string, cache CRLCache) error {
	if v.cacheDir == "" {
		return nil
	}
	disk := diskEvidence{DER: list.der, Withdrawn: list.revoked, Responses: map[string]diskResponse{}, Local: point == "local" || s.local && s.list != nil && s.list.hash == list.hash}
	if s.list != nil && s.list.hash == list.hash {
		for url, entry := range s.responses {
			disk.Responses[url] = diskResponse{entry.header, entry.fresh}
		}
	}
	if cache.header != nil {
		disk.Responses[point] = diskResponse{cache.header, cache.fresh}
	}
	data, err := json.Marshal(disk)
	if err != nil {
		return err
	}
	return atomicfile.Write(filepath.Join(v.cacheDir, hex.EncodeToString(s.key[:])+".json"), data)
}

// stateForIssuer is called with v.mu held, including when a previously evicted issuer returns.
func (v *Verifier) stateForIssuer(key [32]byte, issuer *x509.Certificate) (*issuerState, error) {
	now := time.Now()
	s := v.issuers[key]
	if s == nil {
		if len(v.issuers) >= 128 && !v.evictIdle(now) {
			return nil, errCapacity
		}
		s = &issuerState{key: key, responses: make(map[string]CRLCache), status: CRLStatus{Issuer: fmt.Sprintf("%x", sha256.Sum256(issuer.Raw))}}
		v.issuers[key] = s
	}
	s.used = now
	if issuer.NotAfter.After(s.validUntil) {
		s.validUntil = issuer.NotAfter
	}
	return s, nil
}

func cacheList(list *x509.RevocationList) *cachedList {
	next := &cachedList{
		der:         bytes.Clone(list.Raw),
		listVersion: listVersion{issued: list.ThisUpdate, number: list.Number, hash: sha256.Sum256(list.Raw)},
		until:       list.NextUpdate,
		revoked:     make(map[string]bool, len(list.RevokedCertificateEntries)),
	}
	for _, entry := range list.RevokedCertificateEntries {
		next.revoked[entry.SerialNumber.String()] = true
	}
	for serial := range next.revoked {
		next.size += len(serial) + 64
	}
	return next
}

func (list *cachedList) remember(withdrawals map[string]bool) {
	for serial := range withdrawals {
		if !list.revoked[serial] {
			list.revoked[serial] = true
			list.size += len(serial) + 64
		}
	}
}
