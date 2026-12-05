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

// Revocation selects a certificate, its successors, or every registered certificate of a key.
type Revocation struct {
	Serial     *big.Int
	Successors bool
	Peer       *pki.PeerID
	Reason     int
}

// Revoke atomically records explicit withdrawals and their publishable CRL.
func (s *Store) Revoke(ctx context.Context, in Revocation) ([]byte, error) {
	if (in.Serial == nil) == (in.Peer == nil) || in.Serial != nil && in.Serial.Sign() <= 0 || in.Reason < 0 || in.Reason > 10 || in.Reason == 7 || in.Reason == 8 || in.Peer != nil && in.Successors {
		return nil, errors.New("invalid revocation selection or reason")
	}
	var data []byte
	err := s.withState(ctx, func() error {
		selected := map[string]bool{}
		if in.Serial != nil {
			selected[in.Serial.String()] = true
		}
		for id, c := range s.certificates {
			peer, err := pki.NewPeerID(c.PublicKey)
			if err != nil {
				return err
			}
			if in.Peer != nil && peer == *in.Peer {
				selected[c.SerialNumber.String()] = true
			}
			if in.Serial != nil && c.SerialNumber.Cmp(in.Serial) == 0 && in.Successors {
				for next := s.successors[id]; next != ""; next = s.successors[next] {
					selected[s.certificates[next].SerialNumber.String()] = true
				}
			}
		}
		var additions []x509.RevocationListEntry
		for serial := range selected {
			if _, exists := s.withdrawn[serial]; exists {
				continue
			}
			n, _ := new(big.Int).SetString(serial, 10)
			additions = append(additions, x509.RevocationListEntry{SerialNumber: n, RevocationTime: time.Now().UTC(), ReasonCode: in.Reason})
		}
		err := s.publishCRL(ctx, "revoke", additions, in.Peer)
		if err == nil {
			data = slices.Clone(s.list.Raw)
		}
		return err
	})
	return data, err
}

// Unblock permits future issuance without undoing any serial withdrawal.
func (s *Store) Unblock(ctx context.Context, peer pki.PeerID) error {
	return s.withState(ctx, func() error {
		if !s.blocked[peer] {
			return nil
		}
		return s.mutate(ctx, "unblock", false, func(r *record) error { r.Unblock = &peer; return nil })
	})
}

func (s *Store) publishCRL(ctx context.Context, action string, additions []x509.RevocationListEntry, block *pki.PeerID) error {
	return s.mutate(ctx, action, true, func(r *record) error {
		now := time.Now().UTC().Truncate(time.Second)
		if err := s.authority.Validate(now); err != nil {
			return err
		}
		end := s.limitValidity(now.Add(30 * 24 * time.Hour))
		if !end.After(now) {
			return errors.New("issuer expired")
		}
		entries := make(map[string]x509.RevocationListEntry, len(s.withdrawn)+len(additions))
		for serial, e := range s.withdrawn {
			entries[serial] = e
		}
		for _, e := range additions {
			entries[e.SerialNumber.String()] = e
		}
		for _, c := range s.certificates {
			if !now.Before(c.NotAfter) {
				delete(entries, c.SerialNumber.String())
			}
		}
		list := &x509.RevocationList{ThisUpdate: now, NextUpdate: end}
		list.Number, _ = new(big.Int).SetString(r.Number, 10)
		for _, e := range entries {
			list.RevokedCertificateEntries = append(list.RevokedCertificateEntries, e)
		}
		slices.SortFunc(list.RevokedCertificateEntries, func(a, b x509.RevocationListEntry) int { return a.SerialNumber.Cmp(b.SerialNumber) })
		der, err := x509.CreateRevocationList(rand.Reader, list, s.authority.Chain[0], s.authority.Signer)
		if err != nil {
			return err
		}
		if len(der) > pki.MaxCRLBytes {
			return pki.ErrCRLTooLarge
		}
		if _, err = pki.ParseCRLUpdate(der, s.authority.Chain[0], s.list); err != nil {
			return err
		}
		r.CRL = der
		r.Revocations = additions
		r.Block = block
		return nil
	})
}

// CRLSnapshot is an immutable committed representation. Callers must not modify DER.
type CRLSnapshot struct {
	DER                    []byte
	ETag                   string
	ThisUpdate, NextUpdate time.Time
}

// Snapshot returns the current immutable publication without copying or reparsing it.
func (s *Store) Snapshot(ctx context.Context, force bool) (CRLSnapshot, error) {
	var snapshot CRLSnapshot
	err := s.withState(ctx, func() error {
		now := time.Now()
		end := s.limitValidity(s.authority.Chain[0].NotAfter)
		refresh := s.list == nil || force
		if s.list != nil && now.Before(end) {
			refresh = refresh || !now.Before(s.list.NextUpdate) || s.list.NextUpdate.Sub(now) <= 7*24*time.Hour && s.list.NextUpdate.Before(end)
		}
		if refresh {
			if err := s.publishCRL(ctx, "crl", nil, nil); err != nil {
				return err
			}
		}
		snapshot = CRLSnapshot{DER: s.list.Raw, ETag: s.crlETag, ThisUpdate: s.list.ThisUpdate, NextUpdate: s.list.NextUpdate}
		return nil
	})
	return snapshot, err
}

// CRL exports a private copy of the current signed publication.
func (s *Store) CRL(ctx context.Context, force bool) ([]byte, error) {
	snapshot, err := s.Snapshot(ctx, force)
	return slices.Clone(snapshot.DER), err
}

// Maintain refreshes the CRL until ctx is canceled.
func (s *Store) Maintain(ctx context.Context) error {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		if _, err := s.Snapshot(ctx, false); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}
