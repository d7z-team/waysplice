// Package issuer records local issuance, renewal and revocation for one signing authority.
package issuer

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"math/big"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"time"

	"gopkg.d7z.net/waysplice/internal/atomicfile"
	"gopkg.d7z.net/waysplice/pki"
	"gopkg.d7z.net/waysplice/pki/renewal"
)

// Options binds a private state directory to a complete, explicitly trusted CA chain.
type Options struct{ Authority pki.Issuer }

// Inventory imports a complete externally managed issuance history.
type Inventory struct {
	Certificates [][]byte                   `json:"certificates"`
	CRL          []byte                     `json:"crl"`
	Renewals     map[string]string          `json:"renewals,omitempty"`
	Blocked      []pki.PeerID               `json:"blocked,omitempty"`
	Withdrawals  []x509.RevocationListEntry `json:"withdrawals,omitempty"`
	History      [][]byte                   `json:"history,omitempty"`
	Number       string                     `json:"number,omitempty"`
}

// Receipt describes a committed operation without duplicating its signed material in memory.
type Receipt struct {
	Sequence    uint64    `json:"sequence"`
	Action      string    `json:"action"`
	Time        time.Time `json:"time"`
	Certificate string    `json:"certificate,omitempty"`
	Serial      string    `json:"serial,omitempty"`
	Predecessor string    `json:"predecessor,omitempty"`

	Number string `json:"number,omitempty"`
}

// Store serializes each operation with other CLI and server processes using the same directory.
type Store struct {
	gate         chan struct{}
	dir          string
	authority    pki.Issuer
	head         head
	number       *big.Int
	list         *x509.RevocationList
	crlETag      string
	withdrawn    map[string]x509.RevocationListEntry
	blocked      map[pki.PeerID]bool
	allocations  map[netip.Addr]map[string]*x509.Certificate
	certificates map[string]*x509.Certificate
	serials      map[string]string
	history      [][]*x509.Certificate
	successors   map[string]string
	records      []Receipt
	// fault is used only by crash-boundary tests.
	fault func(string) error
}

// Open opens initialized state and recovers interrupted commits. It never creates a new history.
func Open(ctx context.Context, dir string, opts Options) (*Store, error) {
	if err := validateAuthority(opts.Authority); err != nil {
		return nil, err
	}
	s := newStore(dir, opts.Authority)
	if err := s.withState(ctx, func() error { return nil }); err != nil {
		return nil, err
	}
	return s, nil
}

func validateAuthority(ca pki.Issuer) error {
	if len(ca.Chain) == 0 || ca.Chain[0] == nil {
		return errors.New("CA chain required")
	}
	at := ca.Chain[0].NotBefore
	for _, c := range ca.Chain {
		if c == nil {
			return errors.New("invalid CA chain")
		}
		if c.NotBefore.After(at) {
			at = c.NotBefore
		}
	}
	if err := pki.ValidateIssuerChain(ca.Chain, at); err != nil {
		return err
	}
	if ca.Chain[0].KeyUsage&x509.KeyUsageCRLSign == 0 {
		return errors.New("CA requires CRL signing usage")
	}
	if ca.Signer != nil && !pki.MatchesKey(ca.Signer, ca.Chain[0]) {
		return errors.New("issuer key mismatch")
	}
	return nil
}

// Initialize creates a new history or imports a complete inventory and revocation baseline.
func Initialize(ctx context.Context, dir string, opts Options, inventory Inventory) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := validateAuthority(opts.Authority); err != nil {
		return err
	}
	baseline := inventory.CRL
	if len(inventory.Certificates) > 0 && len(baseline) == 0 {
		return errors.New("inventory requires a full CRL baseline")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() || runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return errors.New("state directory requires mode 0700")
	}
	if err = atomicfile.SyncDir(filepath.Dir(dir)); err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(dir, ".lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	if err = lockFile(ctx, f); err != nil {
		return err
	}
	defer func() { _ = unlockFile(f) }()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.Name() != ".lock" {
			return errors.New("state directory must be empty")
		}
	}
	if len(baseline) != 0 {
		list, err := pki.ParseFullCRL(baseline, opts.Authority.Chain[0])
		if err != nil {
			return err
		}
		if list.ThisUpdate.After(time.Now()) {
			return errors.New("CRL baseline is from the future")
		}
		baseline = list.Raw
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	initial := record{Sequence: 1, Action: "initialize", Time: time.Now().UTC(), CRL: baseline, Inventory: &inventory, Number: inventory.Number}
	preview := newStore(dir, opts.Authority)
	if err := preview.apply(initial); err != nil {
		return err
	}
	chain := ChainPEM(opts.Authority.Chain, true)
	if err = atomicfile.Write(filepath.Join(dir, "ca.pem"), chain); err != nil {
		return err
	}
	if err = os.Mkdir(filepath.Join(dir, "records"), 0o700); err != nil {
		return err
	}
	data, err := json.Marshal(initial)
	if err != nil {
		return err
	}
	if err = atomicfile.Write(filepath.Join(dir, "records", "00000000000000000001.json"), data); err != nil {
		return err
	}
	h, err := json.Marshal(head{Sequence: 1, Hash: renewal.Fingerprint(data)})
	if err != nil {
		return err
	}
	if err = atomicfile.Write(filepath.Join(dir, "head.json"), h); err != nil {
		return err
	}
	return nil
}

func newStore(dir string, authority pki.Issuer) *Store {
	return &Store{dir: dir, authority: authority, gate: make(chan struct{}, 1), number: new(big.Int), certificates: map[string]*x509.Certificate{}, serials: map[string]string{}, successors: map[string]string{}, withdrawn: map[string]x509.RevocationListEntry{}, blocked: map[pki.PeerID]bool{}, allocations: map[netip.Addr]map[string]*x509.Certificate{}}
}

func (s *Store) apply(r record) error {
	if r.Number != "" {
		n, ok := new(big.Int).SetString(r.Number, 10)
		if !ok || n.Sign() < 0 || n.Cmp(s.number) < 0 {
			return errors.New("invalid reserved CRL number")
		}
		s.number = n
	}
	if len(r.Chain) > 0 {
		chain, err := pki.ParseCertificatesPEM(r.Chain)
		if err != nil {
			return err
		}
		next := pki.Issuer{Chain: chain, Signer: s.authority.Signer, CRLURLs: s.authority.CRLURLs}
		if err = validateAuthority(next); err != nil {
			return err
		}
		if !bytes.Equal(chain[0].RawSubject, s.authority.Chain[0].RawSubject) || !bytes.Equal(chain[0].RawSubjectPublicKeyInfo, s.authority.Chain[0].RawSubjectPublicKeyInfo) {
			return errors.New("rebind changed signing identity")
		}
		s.history = append(s.history, s.authority.Chain)
		s.authority = next
	}
	if r.Inventory != nil {
		for _, encoded := range r.Inventory.History {
			chain, err := pki.ParseCertificatesPEM(encoded)
			if err != nil {
				return err
			}
			if err = validateAuthority(pki.Issuer{Chain: chain}); err != nil {
				return err
			}
			if !bytes.Equal(chain[0].RawSubject, s.authority.Chain[0].RawSubject) || !bytes.Equal(chain[0].RawSubjectPublicKeyInfo, s.authority.Chain[0].RawSubjectPublicKeyInfo) {
				return errors.New("inventory changed signing identity")
			}
			s.history = append(s.history, chain)
		}
		for _, der := range r.Inventory.Certificates {
			if err := s.indexCertificate(der); err != nil {
				return err
			}
		}
		for old, next := range r.Inventory.Renewals {
			a, b := s.certificates[old], s.certificates[next]
			if a == nil || b == nil || !bytes.Equal(a.RawSubjectPublicKeyInfo, b.RawSubjectPublicKeyInfo) || !bytes.Equal(a.RawSubject, b.RawSubject) || !b.NotAfter.After(a.NotAfter) || !reflect.DeepEqual(a.Extensions, b.Extensions) {
				return errors.New("invalid imported renewal")
			}
			s.successors[old] = next
		}
		for _, e := range r.Inventory.Withdrawals {
			if e.SerialNumber == nil || e.SerialNumber.Sign() <= 0 {
				return errors.New("invalid imported withdrawal")
			}
			s.withdrawn[e.SerialNumber.String()] = e
		}
		for _, peer := range r.Inventory.Blocked {
			s.blocked[peer] = true
		}
	}
	if len(r.CRL) > 0 {
		list, err := pki.ParseCRLUpdate(r.CRL, s.authority.Chain[0], s.list)
		if err != nil {
			return err
		}
		s.list = list
		s.crlETag = `"` + renewal.Fingerprint(list.Raw) + `"`
		if r.Action == "initialize" {
			for _, e := range list.RevokedCertificateEntries {
				s.withdrawn[e.SerialNumber.String()] = e
			}
		}
		if list.Number.Cmp(s.number) > 0 {
			s.number.Set(list.Number)
		}
	}
	for _, e := range r.Revocations {
		s.withdrawn[e.SerialNumber.String()] = e
	}
	if r.Block != nil {
		s.blocked[*r.Block] = true
	}
	if r.Unblock != nil {
		delete(s.blocked, *r.Unblock)
	}
	if len(r.Certificate) > 0 {
		if err := s.indexCertificate(r.Certificate); err != nil {
			return err
		}
		if len(r.Predecessor) > 0 {
			prev := renewal.Fingerprint(r.Predecessor)
			if s.certificates[prev] == nil || s.successors[prev] != "" {
				return errors.New("invalid renewal predecessor")
			}
			s.successors[prev] = renewal.Fingerprint(r.Certificate)
		}
	}
	receipt := Receipt{Sequence: r.Sequence, Action: r.Action, Time: r.Time, Number: r.Number}
	if len(r.Certificate) > 0 {
		receipt.Certificate = renewal.Fingerprint(r.Certificate)
		receipt.Serial = s.certificates[receipt.Certificate].SerialNumber.String()
	}
	if len(r.Predecessor) > 0 {
		receipt.Predecessor = renewal.Fingerprint(r.Predecessor)
	}
	s.records = append(s.records, receipt)
	return nil
}

func (s *Store) indexCertificate(der []byte) error {
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return err
	}
	if err = c.CheckSignatureFrom(s.authority.Chain[0]); err != nil {
		return err
	}
	if !bytes.Equal(c.RawIssuer, s.authority.Chain[0].RawSubject) {
		return errors.New("certificate issuer mismatch")
	}
	id := renewal.Fingerprint(der)
	if oldID := s.serials[c.SerialNumber.String()]; oldID != "" && oldID != id {
		return errors.New("duplicate certificate serial")
	}
	s.serials[c.SerialNumber.String()] = id
	validErr := validateIssuedProfile(c, s.authority.Chain)
	for _, historical := range s.history {
		if validErr == nil {
			break
		}
		validErr = validateIssuedProfile(c, historical)
	}
	if validErr != nil {
		return validErr
	}
	s.certificates[id] = c
	if !c.IsCA {
		for _, ip := range c.IPAddresses {
			addr, ok := netip.AddrFromSlice(ip)
			if !ok {
				return errors.New("invalid certificate address")
			}
			addr = addr.Unmap()
			if s.allocations[addr] == nil {
				s.allocations[addr] = map[string]*x509.Certificate{}
			}
			s.allocations[addr][id] = c
		}
	}
	return nil
}

func validateIssuedProfile(c *x509.Certificate, chain []*x509.Certificate) error {
	at := c.NotBefore
	for _, parent := range chain {
		if parent.NotBefore.After(at) {
			at = parent.NotBefore
		}
	}
	full := append([]*x509.Certificate{c}, chain...)
	if c.IsCA {
		if err := pki.ValidateIssuerChain(full, at); err != nil {
			return err
		}
	} else if len(c.IPAddresses) == 0 {
		for _, usage := range []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth} {
			if _, _, err := pki.VerifyNode(full, chain[len(chain)-1], usage, at); err != nil {
				return err
			}
		}
	} else {
		var cluster *x509.Certificate
		for _, parent := range chain {
			scope, ok, err := pki.CertificateScope(parent)
			if err != nil {
				return err
			}
			if ok && scope.Cluster {
				cluster = parent
				break
			}
		}
		plan, err := pki.ReadClusterCA(cluster)
		if err != nil {
			return err
		}
		roots := x509.NewCertPool()
		roots.AddCert(chain[len(chain)-1])
		peer, err := pki.NewPeerID(c.PublicKey)
		if err != nil {
			return err
		}
		if _, err = pki.VerifyGrant(full, roots, plan, peer, at); err != nil {
			return err
		}
	}
	return nil
}

// Rebind explicitly installs a new chain for the same signing key and subject.
func (s *Store) Rebind(ctx context.Context, chain []*x509.Certificate) error {
	return s.withState(ctx, func() error {
		next := pki.Issuer{Chain: chain, Signer: s.authority.Signer}
		if err := validateAuthority(next); err != nil {
			return err
		}
		if !bytes.Equal(chain[0].RawSubject, s.authority.Chain[0].RawSubject) || !bytes.Equal(chain[0].RawSubjectPublicKeyInfo, s.authority.Chain[0].RawSubjectPublicKeyInfo) {
			return errors.New("rebind changed signing identity")
		}
		return s.mutate(ctx, "rebind", false, func(r *record) error { r.Chain = ChainPEM(chain, true); return nil })
	})
}
