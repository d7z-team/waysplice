package issuer

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"math/big"
	"slices"
	"time"

	"gopkg.d7z.net/waysplice/pki"
)

// Revoke withdraws a direct serial and every recorded replacement descended from it.
func (s *Store) Revoke(ctx context.Context, serial *big.Int, reason int) ([]byte, error) {
	if serial == nil || serial.Sign() <= 0 || reason < 0 || reason > 10 || reason == 7 || reason == 8 {
		return nil, errors.New("invalid serial or revocation reason")
	}
	var data []byte
	err := s.withState(ctx, func() error {
		entries := s.crlEntries()
		pending := []*big.Int{serial}
		for len(pending) > 0 {
			n := pending[0]
			pending = pending[1:]
			if !slices.ContainsFunc(entries, func(e x509.RevocationListEntry) bool { return e.SerialNumber.Cmp(n) == 0 }) {
				entries = append(entries, x509.RevocationListEntry{SerialNumber: n, RevocationTime: time.Now().UTC(), ReasonCode: reason})
			}
			for _, link := range s.successors {
				if link.Old.SerialNumber.Cmp(n) == 0 {
					pending = append(pending, link.Next.SerialNumber)
				}
			}
		}
		if err := s.publishCRL(ctx, "revoke", entries); err != nil {
			return err
		}
		data = slices.Clone(s.list.Raw)
		return nil
	})
	return data, err
}

func (s *Store) crlEntries() []x509.RevocationListEntry {
	if s.list == nil {
		return nil
	}
	return slices.Clone(s.list.RevokedCertificateEntries)
}

func (s *Store) publishCRL(ctx context.Context, action string, entries []x509.RevocationListEntry) error {
	return s.mutate(ctx, action, true, func(r *record) error {
		number, _ := new(big.Int).SetString(r.Number, 10)
		now := time.Now().UTC().Truncate(time.Second)
		end := now.Add(30 * 24 * time.Hour)
		for _, c := range s.authority.Chain {
			if end.After(c.NotAfter) {
				end = c.NotAfter
			}
		}
		if !end.After(now) {
			return errors.New("issuer expired")
		}
		list := &x509.RevocationList{Number: number, ThisUpdate: now, NextUpdate: end, RevokedCertificateEntries: entries}
		data, err := x509.CreateRevocationList(rand.Reader, list, s.authority.Chain[0], s.authority.Signer)
		if err != nil {
			return err
		}
		if len(data) > pki.MaxCRLBytes {
			return pki.ErrCRLTooLarge
		}
		if _, err = pki.ParseCRLUpdate(data, s.authority.Chain[0], s.list); err != nil {
			return err
		}
		r.CRL = data
		return nil
	})
}

// CRL applies due retirements and returns a fresh full CRL. Force requests a new signed version.
func (s *Store) CRL(ctx context.Context, force bool) ([]byte, error) {
	snapshot, err := s.currentCRL(ctx, force)
	if err != nil {
		return nil, err
	}
	return slices.Clone(snapshot.list.Raw), nil
}

type crlSnapshot struct {
	list *x509.RevocationList
	etag string
}

// Committed lists stay immutable while HTTP responses use their signed bytes.
func (s *Store) currentCRL(ctx context.Context, force bool) (crlSnapshot, error) {
	var snapshot crlSnapshot
	err := s.withState(ctx, func() error {
		var due []x509.RevocationListEntry
		now := time.Now()
		for _, link := range s.successors {
			if !link.Confirmed || now.Before(link.RetireAt) || !now.Before(link.Old.NotAfter) || s.revoked(link.Old) {
				continue
			}
			due = append(due, x509.RevocationListEntry{SerialNumber: link.Old.SerialNumber, RevocationTime: now.UTC(), ReasonCode: 4})
		}
		refresh := s.list == nil
		if s.list != nil {
			// A CA nearing expiry keeps its final list until that list expires.
			end := s.authority.Chain[0].NotAfter
			for _, c := range s.authority.Chain {
				if c.NotAfter.Before(end) {
					end = c.NotAfter
				}
			}
			refresh = !now.Before(s.list.NextUpdate) || s.list.NextUpdate.Sub(now) <= 7*24*time.Hour && s.list.NextUpdate.Before(end)
		}
		if force || len(due) > 0 || refresh {
			if err := s.publishCRL(ctx, "crl", append(s.crlEntries(), due...)); err != nil {
				return err
			}
		}
		snapshot = crlSnapshot{list: s.list, etag: s.crlETag}
		return nil
	})
	return snapshot, err
}
