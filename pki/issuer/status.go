package issuer

import (
	"context"
	"crypto/x509"
	"errors"
	"slices"

	"gopkg.d7z.net/waysplice/pki"
)

// ReadStatus verifies committed receipts using the configured public CA chain.
// Historical reads allow expired CAs and leave pending operations for the signing service.
func ReadStatus(ctx context.Context, dir string, chain []*x509.Certificate) ([]Receipt, error) {
	if len(chain) == 0 {
		return nil, errors.New("CA chain required")
	}
	for _, c := range chain {
		if c == nil {
			return nil, errors.New("invalid CA chain")
		}
	}
	at := chain[0].NotBefore
	for _, c := range chain {
		if c.NotBefore.After(at) {
			at = c.NotBefore
		}
	}
	if err := pki.ValidateIssuerChain(chain, at); err != nil {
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
