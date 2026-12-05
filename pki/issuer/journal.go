package issuer

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"gopkg.d7z.net/waysplice/internal/atomicfile"
	"gopkg.d7z.net/waysplice/pki"
	"gopkg.d7z.net/waysplice/pki/renewal"
)

// record is an immutable journal entry. Certificate and CRL contain signed DER.
type record struct {
	Sequence    uint64    `json:"sequence"`
	Previous    string    `json:"previous"`
	Action      string    `json:"action"`
	Time        time.Time `json:"time"`
	Certificate []byte    `json:"certificate,omitempty"`
	Predecessor []byte    `json:"predecessor,omitempty"`

	CRL         []byte                     `json:"crl,omitempty"`
	Revocations []x509.RevocationListEntry `json:"revocations,omitempty"`
	Block       *pki.PeerID                `json:"block,omitempty"`
	Unblock     *pki.PeerID                `json:"unblock,omitempty"`
	Inventory   *Inventory                 `json:"inventory,omitempty"`
	Chain       []byte                     `json:"chain,omitempty"`
	Number      string                     `json:"number,omitempty"`
}

type head struct {
	Sequence uint64 `json:"sequence"`
	Hash     string `json:"hash"`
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
	stored, err := pki.ParseCertificatesPEM(chain)
	if err != nil {
		return err
	}
	if !bytes.Equal(stored[0].RawSubject, s.authority.Chain[0].RawSubject) || !bytes.Equal(stored[0].RawSubjectPublicKeyInfo, s.authority.Chain[0].RawSubjectPublicKeyInfo) {
		return errors.New("state belongs to a different signing authority")
	}
	if s.head.Sequence == 0 {
		s.authority.Chain = stored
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
		s.head = head{Sequence: seq, Hash: renewal.Fingerprint(data)}
	}
	if s.head != h {
		return errors.New("state head digest mismatch")
	}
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
	h := head{Sequence: r.Sequence, Hash: renewal.Fingerprint(data)}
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
