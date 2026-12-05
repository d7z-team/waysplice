package issuer

import (
	"bytes"
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"slices"

	"gopkg.d7z.net/waysplice/pki"
)

// ReadStatus verifies committed receipts using the configured public CA chain.
// Historical reads allow expired CAs and leave pending operations for the signing service.
func ReadStatus(ctx context.Context, dir string, chain []*x509.Certificate) ([]Receipt, error) {
	if err := validateAuthority(pki.Issuer{Chain: chain}); err != nil {
		return nil, err
	}
	s := newStore(dir, pki.Issuer{Chain: chain})
	var receipts []Receipt
	err := s.withLock(ctx, func() error {
		if err := s.load(ctx); err != nil {
			return err
		}
		receipts = slices.Clone(s.records)
		return nil
	})
	return receipts, err
}

// Status returns committed receipts, including any external CLI operations.
func (s *Store) Status(ctx context.Context) ([]Receipt, error) {
	var records []Receipt
	err := s.withState(ctx, func() error { records = slices.Clone(s.records); return nil })
	return records, err
}

// Export returns a private copy of the complete logical inventory for an explicit authority import.
func (s *Store) Export(ctx context.Context) (Inventory, error) {
	var inventory Inventory
	err := s.withState(ctx, func() error {
		inventory.Number = s.number.String()
		seen := map[string]bool{}
		for _, chain := range append([][]*x509.Certificate{s.authority.Chain}, s.history...) {
			encoded := ChainPEM(chain, true)
			if !seen[string(encoded)] {
				seen[string(encoded)] = true
				inventory.History = append(inventory.History, encoded)
			}
		}
		inventory.Renewals = make(map[string]string, len(s.successors))
		for _, c := range s.certificates {
			inventory.Certificates = append(inventory.Certificates, bytes.Clone(c.Raw))
		}
		for old, next := range s.successors {
			inventory.Renewals[old] = next
		}
		cloneExtensions := func(extensions []pkix.Extension) []pkix.Extension {
			cloned := slices.Clone(extensions)
			for i := range cloned {
				cloned[i].Id = slices.Clone(cloned[i].Id)
				cloned[i].Value = bytes.Clone(cloned[i].Value)
			}
			return cloned
		}
		for _, entry := range s.withdrawn {
			entry.Raw = bytes.Clone(entry.Raw)
			entry.SerialNumber = new(big.Int).Set(entry.SerialNumber)
			entry.Extensions = cloneExtensions(entry.Extensions)
			entry.ExtraExtensions = cloneExtensions(entry.ExtraExtensions)
			inventory.Withdrawals = append(inventory.Withdrawals, entry)
		}
		slices.SortFunc(inventory.Withdrawals, func(a, b x509.RevocationListEntry) int { return a.SerialNumber.Cmp(b.SerialNumber) })
		for peer := range s.blocked {
			inventory.Blocked = append(inventory.Blocked, peer)
		}
		if s.list != nil {
			inventory.CRL = bytes.Clone(s.list.Raw)
		}
		return nil
	})
	return inventory, err
}
