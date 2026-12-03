// Package issuer records operations for one CA and serves signed certificate renewals.
package issuer

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"gopkg.d7z.net/waysplice/internal/atomicfile"
	"gopkg.d7z.net/waysplice/internal/pkihttp"
	"gopkg.d7z.net/waysplice/pki"
)

// Options binds a private state directory to a complete, explicitly trusted CA chain.
type Options struct {
	Authority   pki.Issuer
	RetireDelay time.Duration
	// Client controls CRL retrieval; HTTP must stay on authenticated mesh paths.
	Client *http.Client
}

// record is an immutable journal entry. Certificate and CRL contain signed DER.
type record struct {
	Sequence    uint64    `json:"sequence"`
	Previous    string    `json:"previous"`
	Action      string    `json:"action"`
	Time        time.Time `json:"time"`
	Certificate []byte    `json:"certificate,omitempty"`
	Predecessor []byte    `json:"predecessor,omitempty"`
	Confirm     string    `json:"confirm,omitempty"`
	RetireAt    time.Time `json:"retire_at,omitzero"`
	CRL         []byte    `json:"crl,omitempty"`
	Number      string    `json:"number,omitempty"`
}

// Receipt describes a committed operation without duplicating its signed material in memory.
type Receipt struct {
	Sequence    uint64    `json:"sequence"`
	Action      string    `json:"action"`
	Time        time.Time `json:"time"`
	Certificate string    `json:"certificate,omitempty"`
	Serial      string    `json:"serial,omitempty"`
	Predecessor string    `json:"predecessor,omitempty"`
	Confirm     string    `json:"confirm,omitempty"`
	RetireAt    time.Time `json:"retire_at,omitzero"`
	Number      string    `json:"number,omitempty"`
}

type head struct {
	Sequence uint64 `json:"sequence"`
	Hash     string `json:"hash"`
}

type replacement struct {
	Old, Next *x509.Certificate
	Confirmed bool
	RetireAt  time.Time
}

// Store serializes each operation with other CLI and server processes using the same directory.
type Store struct {
	gate         chan struct{}
	dir          string
	authority    pki.Issuer
	delay        time.Duration
	verifier     *pkihttp.Verifier
	ownsClient   bool
	head         head
	number       *big.Int
	list         *x509.RevocationList
	crlETag      string
	withdrawn    map[string]bool
	certificates map[string]*x509.Certificate
	successors   map[string]*replacement
	predecessors map[string]*replacement
	records      []Receipt
	// fault is used only by crash-boundary tests.
	fault func(string) error
}

// Open opens initialized state and recovers interrupted commits. It never creates a new history.
func Open(ctx context.Context, dir string, opts Options) (*Store, error) {
	if err := opts.Authority.Validate(time.Now()); err != nil {
		return nil, err
	}
	if opts.Authority.Chain[0].KeyUsage&x509.KeyUsageCRLSign == 0 {
		return nil, errors.New("CA requires CRL signing usage")
	}
	if opts.RetireDelay < 0 {
		return nil, errors.New("negative retirement delay")
	}
	if opts.RetireDelay == 0 {
		opts.RetireDelay = time.Hour
	}
	s := newStore(dir, opts.Authority)
	s.delay = opts.RetireDelay
	client := opts.Client
	if client == nil {
		client = pkihttp.NewClient(pkihttp.ClientOptions{RootCA: opts.Authority.Chain[len(opts.Authority.Chain)-1]})
		s.ownsClient = true
	}
	s.verifier = pkihttp.NewVerifier(client)
	err := s.withState(ctx, func() error { return nil })
	if err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

// Initialize starts a history from an explicit first issuance or a verified full CRL baseline.
func Initialize(ctx context.Context, dir string, opts Options, first bool, baseline []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if first == (len(baseline) != 0) {
		return errors.New("choose exactly one of first issuance or a full CRL baseline")
	}
	if err := opts.Authority.Validate(time.Now()); err != nil {
		return err
	}
	if opts.Authority.Chain[0].KeyUsage&x509.KeyUsageCRLSign == 0 {
		return errors.New("CA requires CRL signing usage")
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
	chain := ChainPEM(opts.Authority.Chain, true)
	if err = atomicfile.Write(filepath.Join(dir, "ca.pem"), chain); err != nil {
		return err
	}
	if err = os.Mkdir(filepath.Join(dir, "records"), 0o700); err != nil {
		return err
	}
	initial := record{Sequence: 1, Action: "initialize", Time: time.Now().UTC(), CRL: baseline}
	data, err := json.Marshal(initial)
	if err != nil {
		return err
	}
	if err = atomicfile.Write(filepath.Join(dir, "records", "00000000000000000001.json"), data); err != nil {
		return err
	}
	h, err := json.Marshal(head{Sequence: 1, Hash: pkihttp.Fingerprint(data)})
	if err != nil {
		return err
	}
	if err = atomicfile.Write(filepath.Join(dir, "head.json"), h); err != nil {
		return err
	}
	return nil
}

func newStore(dir string, authority pki.Issuer) *Store {
	return &Store{dir: dir, authority: authority, gate: make(chan struct{}, 1), number: new(big.Int), certificates: map[string]*x509.Certificate{}, successors: map[string]*replacement{}, predecessors: map[string]*replacement{}}
}

func (s *Store) withLock(ctx context.Context, fn func() error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case s.gate <- struct{}{}:
		defer func() { <-s.gate }()
	case <-ctx.Done():
		return ctx.Err()
	}
	info, err := os.Lstat(s.dir)
	if err != nil {
		return err
	}
	if !info.IsDir() || runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return errors.New("state directory requires mode 0700")
	}
	f, err := os.Open(filepath.Join(s.dir, ".lock"))
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	if err = lockFile(ctx, f); err != nil {
		return err
	}
	defer func() { _ = unlockFile(f) }()
	if err = ctx.Err(); err != nil {
		return err
	}
	chain, err := os.ReadFile(filepath.Join(s.dir, "ca.pem"))
	if err != nil {
		return err
	}
	if !bytes.Equal(chain, ChainPEM(s.authority.Chain, true)) {
		return errors.New("state belongs to a different CA chain")
	}
	return fn()
}

func (s *Store) withState(ctx context.Context, fn func() error) error {
	return s.withLock(ctx, func() error {
		if err := s.load(ctx); err != nil {
			return err
		}
		if err := s.recover(); err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		return fn()
	})
}

func (s *Store) readJSON(name string, value any) error {
	data, err := os.ReadFile(filepath.Join(s.dir, name))
	if err != nil {
		return err
	}
	if len(data) > 24<<20 {
		return errors.New("oversized state record")
	}
	return json.Unmarshal(data, value)
}

func (s *Store) writeJSON(name string, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return atomicfile.Write(filepath.Join(s.dir, name), data)
}

func recordName(seq uint64) string { return fmt.Sprintf("records/%020d.json", seq) }

func (s *Store) load(ctx context.Context) error {
	var h head
	if err := s.readJSON("head.json", &h); err != nil {
		return err
	}
	if h.Sequence < s.head.Sequence || h.Sequence == 0 {
		return errors.New("state history rolled back")
	}
	for seq := s.head.Sequence + 1; seq <= h.Sequence; seq++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		data, err := os.ReadFile(filepath.Join(s.dir, recordName(seq)))
		if err != nil {
			return err
		}
		var r record
		if err = json.Unmarshal(data, &r); err != nil {
			return err
		}
		if r.Sequence != seq || r.Previous != s.head.Hash {
			return errors.New("broken state history")
		}
		if err = s.apply(r); err != nil {
			return err
		}
		s.head = head{Sequence: seq, Hash: pkihttp.Fingerprint(data)}
	}
	if s.head != h {
		return errors.New("state head digest mismatch")
	}
	return nil
}

func (s *Store) apply(r record) error {
	if r.Number != "" {
		n, ok := new(big.Int).SetString(r.Number, 10)
		if !ok || n.Sign() < 0 || n.Cmp(s.number) < 0 {
			return errors.New("invalid reserved CRL number")
		}
		s.number = n
	}
	if len(r.CRL) != 0 {
		list, err := pki.ParseCRLUpdate(r.CRL, s.authority.Chain[0], s.list)
		if err != nil {
			return err
		}
		s.list = list
		s.crlETag = `"` + pkihttp.Fingerprint(list.Raw) + `"`
		s.withdrawn = make(map[string]bool, len(list.RevokedCertificateEntries))
		for _, entry := range list.RevokedCertificateEntries {
			s.withdrawn[entry.SerialNumber.String()] = true
		}
		if list.Number.Cmp(s.number) > 0 {
			s.number.Set(list.Number)
		}
	}
	if len(r.Certificate) != 0 {
		c, err := x509.ParseCertificate(r.Certificate)
		if err != nil {
			return err
		}
		if err = c.CheckSignatureFrom(s.authority.Chain[0]); err != nil {
			return err
		}
		id := pkihttp.Fingerprint(c.Raw)
		s.certificates[id] = c
		if len(r.Predecessor) != 0 {
			old, err := x509.ParseCertificate(r.Predecessor)
			if err != nil {
				return err
			}
			if err = old.CheckSignatureFrom(s.authority.Chain[0]); err != nil {
				return err
			}
			prev := pkihttp.Fingerprint(old.Raw)
			if s.successors[prev] != nil {
				return errors.New("duplicate replacement")
			}
			s.certificates[prev] = old
			link := &replacement{Old: old, Next: c}
			s.successors[prev] = link
			s.predecessors[id] = link
		}
	}
	if r.Confirm != "" {
		link := s.predecessors[r.Confirm]
		if link == nil || link.Confirmed {
			return errors.New("invalid confirmation record")
		}
		link.Confirmed = true
		link.RetireAt = r.RetireAt
	}
	receipt := Receipt{Sequence: r.Sequence, Action: r.Action, Time: r.Time, Confirm: r.Confirm, RetireAt: r.RetireAt, Number: r.Number}
	if len(r.Certificate) > 0 {
		receipt.Certificate = pkihttp.Fingerprint(r.Certificate)
		receipt.Serial = s.certificates[receipt.Certificate].SerialNumber.String()
	}
	if len(r.Predecessor) > 0 {
		receipt.Predecessor = pkihttp.Fingerprint(r.Predecessor)
	}
	s.records = append(s.records, receipt)
	return nil
}

func (s *Store) recover() error {
	var intent record
	err := s.readJSON("intent.json", &intent)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if intent.Sequence == s.head.Sequence {
		// The head was committed before the cleanup was interrupted.
		if err = s.readJSON(recordName(intent.Sequence), new(record)); err != nil {
			return err
		}
	} else {
		if intent.Sequence != s.head.Sequence+1 || intent.Previous != s.head.Hash {
			return errors.New("invalid pending operation")
		}
		var r record
		err = s.readJSON("result.json", &r)
		if errors.Is(err, os.ErrNotExist) {
			r = intent
			r.Action = "aborted"
		} else if err != nil {
			return err
		}
		if r.Sequence != intent.Sequence || r.Previous != intent.Previous || r.Number != intent.Number {
			return errors.New("pending result does not match intent")
		}
		if err = s.commit(r); err != nil {
			return err
		}
	}
	for _, name := range []string{"result.json", "intent.json"} {
		if err = os.Remove(filepath.Join(s.dir, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return atomicfile.SyncDir(s.dir)
}

func (s *Store) commit(r record) error {
	data, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if err = atomicfile.Write(filepath.Join(s.dir, recordName(r.Sequence)), data); err != nil {
		return err
	}
	h := head{Sequence: r.Sequence, Hash: pkihttp.Fingerprint(data)}
	if err = s.writeJSON("head.json", h); err != nil {
		return err
	}
	// Reloading also verifies signed material before exposing it to callers.
	return s.load(context.Background())
}

func (s *Store) mutate(ctx context.Context, action string, crl bool, build func(*record) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	r := record{Sequence: s.head.Sequence + 1, Previous: s.head.Hash, Action: action, Time: time.Now().UTC()}
	if crl {
		r.Number = new(big.Int).Add(s.number, big.NewInt(1)).String()
	}
	if err := s.writeJSON("intent.json", r); err != nil {
		return err
	}
	if s.fault != nil {
		if err := s.fault("intent"); err != nil {
			return err
		}
	}
	if err := build(&r); err != nil {
		return errors.Join(err, s.recover())
	}
	if err := s.writeJSON("result.json", r); err != nil {
		return err
	}
	if s.fault != nil {
		if err := s.fault("result"); err != nil {
			return err
		}
	}
	if err := s.commit(r); err != nil {
		return err
	}
	if s.fault != nil {
		if err := s.fault("commit"); err != nil {
			return err
		}
	}
	return s.recover()
}

// Close releases cached HTTP connections. No directory lock is held between operations.
func (s *Store) Close() {
	if s.ownsClient {
		s.verifier.Client.CloseIdleConnections()
	}
}

// Maintain publishes due withdrawals and refreshes the CRL until ctx is canceled.
func (s *Store) Maintain(ctx context.Context) error {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		if _, err := s.currentCRL(ctx, false); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

// Status returns committed receipts, including any external CLI operations.
func (s *Store) Status(ctx context.Context) ([]Receipt, error) {
	var records []Receipt
	err := s.withState(ctx, func() error { records = append([]Receipt(nil), s.records...); return nil })
	return records, err
}
