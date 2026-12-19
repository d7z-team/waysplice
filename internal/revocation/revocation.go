package revocation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"gopkg.d7z.net/waysplice/pki"
)

const ReviewInterval = 5 * time.Minute

var (
	ErrRevoked  = errors.New("certificate revoked")
	errCapacity = errors.New("revocation verifier capacity reached")
)

type Status struct {
	Protocol   string    `json:"protocol"`
	Serial     string    `json:"serial,omitempty"`
	Issuer     string    `json:"issuer"`
	URL        string    `json:"url,omitempty"`
	State      string    `json:"state"`
	Number     string    `json:"number,omitempty"`
	Entries    int       `json:"entries"`
	Accepted   time.Time `json:"accepted,omitzero"`
	NextUpdate time.Time `json:"next_update,omitzero"`
	LastError  string    `json:"last_error,omitempty"`
	Pending    bool      `json:"pending"`
}

type evidenceVersion struct {
	issued time.Time
	number *big.Int
	hash   [32]byte
}

func (version evidenceVersion) supersedes(old evidenceVersion) bool {
	if version.number == nil {
		// A responder can re-sign the same status with a new signature or
		// producedAt. Withdrawals are retained independently of thisUpdate.
		return !version.issued.Before(old.issued)
	}
	return version.number.Cmp(old.number) > 0 && !version.issued.Before(old.issued)
}

const evidenceCapacity = 64 << 20

type evidence struct {
	evidenceVersion
	until      time.Time
	revoked    map[string]bool
	historical []string
	size       int
	der        []byte
}

func (list *evidence) validAt(at time.Time) bool {
	return list != nil && !at.Before(list.issued) && at.Before(list.until)
}

type download struct {
	list     *evidence
	point    string
	canceled bool
	done     chan struct{}
	err      error
}

type cacheEntry struct {
	key         [32]byte
	status      Status
	list        *evidence
	responses   map[string]responseMetadata
	validUntil  time.Time
	uncommitted *evidenceVersion
	pending     *download
	used        time.Time
}

type Verifier struct {
	Client   *http.Client
	Changed  chan struct{}
	Schedule chan struct{}
	mu       sync.Mutex
	entries  map[[32]byte]*cacheEntry
	slots    chan struct{}
	cacheDir string
}

func NewVerifier(client *http.Client, dir string) *Verifier {
	return &Verifier{
		Client: client, cacheDir: dir,
		Changed: make(chan struct{}, 1), Schedule: make(chan struct{}, 1),
		entries: make(map[[32]byte]*cacheEntry), slots: make(chan struct{}, 8),
	}
}

// A complete CRL covers an issuer. An OCSP response covers one CertID.
type source struct {
	issuer *x509.Certificate
	cert   *x509.Certificate
	key    [32]byte
	urls   []string
}

// Recheck requests validation of stored responses on explicit policy reload.
func (v *Verifier) Recheck() {
	v.mu.Lock()
	defer v.mu.Unlock()
	for _, s := range v.entries {
		for point, entry := range s.responses {
			entry.fresh = time.Time{}
			s.responses[point] = entry
		}
	}
}

func (v *Verifier) Status() []Status {
	v.mu.Lock()
	defer v.mu.Unlock()
	var out []Status
	for _, s := range v.entries {
		if s.list == nil && s.status.URL == "" {
			continue
		}
		status := s.status
		if (status.State == "valid" || status.State == "cached") && !time.Now().Before(status.NextUpdate) {
			status.State = "expired"
		}
		out = append(out, status)
	}
	slices.SortFunc(out, func(a, b Status) int {
		if a.Issuer != b.Issuer {
			return strings.Compare(a.Issuer, b.Issuer)
		}
		return strings.Compare(a.Serial, b.Serial)
	})
	return out
}

type reviewDeadline struct{}

// WithReviewBudget bounds network waits across a whole policy review. Local
// denials and signed cache entries still apply after the download window closes.
func WithReviewBudget(ctx context.Context) context.Context {
	return context.WithValue(ctx, reviewDeadline{}, time.Now().Add(requestTimeout))
}

func (v *Verifier) Check(ctx context.Context, chain []*x509.Certificate) (time.Time, error) {
	var downloadCtx context.Context
	var until time.Time
	for i := len(chain) - 2; i >= 0; i-- {
		cert, issuer := chain[i], chain[i+1]
		if len(cert.CRLDistributionPoints)+len(cert.OCSPServer) == 0 {
			continue
		}
		if downloadCtx == nil {
			deadline, ok := ctx.Value(reviewDeadline{}).(time.Time)
			if !ok {
				deadline = time.Now().Add(requestTimeout)
			}
			var cancel context.CancelFunc
			downloadCtx, cancel = context.WithDeadline(ctx, deadline)
			defer cancel()
		}
		end, err := v.checkCertificate(downloadCtx, cert, issuer)
		if ctx.Err() != nil {
			return time.Time{}, ctx.Err()
		}
		if err != nil {
			return time.Time{}, fmt.Errorf("%s serial %s: %w", issuer.Subject, cert.SerialNumber, err)
		}
		if !end.IsZero() && (until.IsZero() || end.Before(until)) {
			until = end
		}
	}
	return until, nil
}

func (v *Verifier) checkCertificate(ctx context.Context, cert, issuer *x509.Certificate) (time.Time, error) {
	serial := cert.SerialNumber.String()
	ca := sha256.Sum256(bytes.Join([][]byte{issuer.RawSubject, issuer.RawSubjectPublicKeyInfo}, nil))
	sources := []source{
		{issuer: issuer, cert: cert, key: sha256.Sum256(append(ca[:], cert.SerialNumber.Bytes()...)), urls: cert.OCSPServer},
		{issuer: issuer, key: ca, urls: cert.CRLDistributionPoints},
	}
	remaining := 0
	v.mu.Lock()
	for _, src := range sources {
		remaining += len(src.urls)
		if len(src.urls) == 0 {
			continue
		}
		if _, err := v.stateFor(src); err != nil {
			v.mu.Unlock()
			return time.Time{}, err
		}
	}
	v.mu.Unlock()

	// Consult both sources before accepting a positive result, including after
	// concurrent downloads. A signed withdrawal survives expiry and pruning.
	cached := func(fresh bool) (time.Time, error) {
		v.mu.Lock()
		defer v.mu.Unlock()
		var end time.Time
		now := time.Now()
		for _, src := range sources {
			s := v.entries[src.key]
			if s == nil {
				continue
			}
			if s.list != nil && s.list.revoked[serial] {
				return time.Time{}, ErrRevoked
			}
			if s.uncommitted != nil {
				return time.Time{}, errCapacity
			}
			if !s.list.validAt(now) || len(src.urls) == 0 {
				continue
			}
			if fresh && !slices.ContainsFunc(src.urls, func(u string) bool { return now.Before(s.responses[u].fresh) }) {
				continue
			}
			if end.IsZero() || end.Before(s.list.until) {
				end = s.list.until
			}
		}
		if !end.IsZero() && end.After(now.Add(ReviewInterval)) {
			end = now.Add(ReviewInterval)
		}
		return end, nil
	}
	if end, err := cached(true); err == ErrRevoked || !end.IsZero() {
		return end, err
	}
	last := errors.New("no usable revocation endpoint")
	for _, src := range sources {
		for _, point := range src.urls {
			if ctx.Err() != nil {
				last = ctx.Err()
				break
			}
			attempts := remaining
			remaining--
			if !pki.ValidRevocationURL(point) {
				continue
			}
			deadline, _ := ctx.Deadline()
			attempt, cancel := context.WithTimeout(ctx, time.Until(deadline)/time.Duration(attempts))
			list, err := v.get(attempt, src, point)
			cancel()
			if err == nil {
				if list.revoked[serial] {
					return time.Time{}, ErrRevoked
				}
				if _, err = cached(false); err != nil {
					return time.Time{}, err
				}
				end := time.Now().Add(ReviewInterval)
				if list.until.Before(end) {
					end = list.until
				}
				return end, nil
			}
			last = err
		}
	}
	if end, err := cached(false); err != nil || !end.IsZero() {
		return end, err
	}
	return time.Time{}, last
}

// Keep withdrawal decisions even when a response cannot be reused for admission.
func (v *Verifier) evictIdle(now time.Time) bool {
	var oldest *cacheEntry
	var key [32]byte
	for k, s := range v.entries {
		if s.pending != nil || now.Before(s.validUntil) && (s.uncommitted != nil || s.list != nil && len(s.list.revoked) > 0) {
			continue
		}
		if oldest == nil || s.used.Before(oldest.used) {
			oldest, key = s, k
		}
	}
	if oldest == nil {
		return false
	}
	delete(v.entries, key)
	return true
}

func (v *Verifier) get(ctx context.Context, src source, point string) (*evidence, error) {
	for {
		v.mu.Lock()
		now := time.Now()
		s, err := v.stateFor(src)
		if err != nil {
			v.mu.Unlock()
			return nil, err
		}
		previous := s.list
		cache := s.responses[point]
		if s.uncommitted != nil {
			cache = responseMetadata{}
		}
		if now.Before(cache.fresh) && previous.validAt(now) {
			s.status.URL, s.status.LastError = point, ""
			s.updateStatus()
			v.mu.Unlock()
			return previous, nil
		}
		if running := s.pending; running != nil {
			v.mu.Unlock()
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-running.done:
			}
			if running.point == point && !running.canceled && (running.err != nil || running.list.validAt(time.Now())) {
				return running.list, running.err
			}
			continue
		}
		call := &download{point: point, done: make(chan struct{})}
		s.pending = call

		s.status.Pending = true
		s.status.URL = point
		v.mu.Unlock()
		var list *evidence
		select {
		case v.slots <- struct{}{}:
			list, cache, err = v.fetch(ctx, src, point, previous, cache)
			<-v.slots
		case <-ctx.Done():
			err = ctx.Err()
		}
		v.mu.Lock()
		if err == nil {
			list, err = v.accept(s, point, list, cache)
		}
		if err != nil {
			list = nil
			s.status.State, s.status.LastError = "unknown", err.Error()
			if previous.validAt(time.Now()) && s.uncommitted == nil {
				s.status.State = "cached"
			}
		}
		s.status.URL, s.status.Pending = point, false
		call.list, call.err, call.canceled = list, err, ctx.Err() != nil
		s.pending = nil
		close(call.done)
		v.mu.Unlock()
		return list, err
	}
}

// hasCapacity accounts for both downloaded and restored evidence under v.mu.
func (v *Verifier) hasCapacity(s *cacheEntry, list *evidence) bool {
	total := list.size
	now := time.Now()
	for key, other := range v.entries {
		switch {
		case other == s:
		case other.pending == nil && !now.Before(other.validUntil):
			delete(v.entries, key)
		case other.list != nil:
			total += other.list.size
		}
	}
	return total <= evidenceCapacity
}

// accept commits a verified list and its HTTP metadata together under v.mu.
func (v *Verifier) accept(s *cacheEntry, point string, list *evidence, cache responseMetadata) (*evidence, error) {
	previous := s.list
	if previous != nil {
		if list.hash == previous.hash {
			list = previous
		} else {
			withdrawn := list.number == nil && len(list.revoked) > 0
			if !withdrawn && !list.supersedes(previous.evidenceVersion) {
				return nil, errors.New("revocation evidence rollback")
			}
			for serial := range previous.revoked {
				list.remember(serial)
			}
		}
	}
	if floor := s.uncommitted; floor != nil && list.hash != floor.hash && !list.supersedes(*floor) {
		return nil, errors.New("revocation evidence rollback or conflicting number")
	}
	if (previous == nil || list.size > previous.size) && !v.hasCapacity(s, list) {
		// Retain the signed version even when its serial index does not fit.
		version := list.evidenceVersion
		first := s.uncommitted == nil
		s.uncommitted = &version
		if first {
			v.notifyChanged()
		}
		return nil, errCapacity
	}
	changed := previous != nil && list.hash != previous.hash
	if previous == nil || changed {
		select {
		case v.Schedule <- struct{}{}:
		default:
		}
	}
	if (previous == nil && len(list.revoked) > 0) || changed && len(list.revoked) > len(previous.revoked) {
		v.notifyChanged()
	}
	if changed {
		clear(s.responses)
	}
	if cache.header == nil {
		delete(s.responses, point)
	} else {
		if _, exists := s.responses[point]; !exists && len(s.responses) >= 8 {
			clear(s.responses)
		}
		s.responses[point] = cache
	}
	if err := v.persist(s, list); err != nil {
		s.list = list
		version := list.evidenceVersion
		if s.uncommitted == nil {
			v.notifyChanged()
		}
		s.uncommitted = &version
		return nil, err
	}
	s.uncommitted = nil
	s.list = list
	s.status.LastError = ""
	s.status.Accepted = time.Now()
	s.updateStatus()
	return list, nil
}

func (v *Verifier) notifyChanged() {
	select {
	case v.Changed <- struct{}{}:
	default:
	}
}

func (v *Verifier) fetch(ctx context.Context, src source, point string, previous *evidence, cache responseMetadata) (*evidence, responseMetadata, error) {
	if src.cert != nil {
		return v.fetchOCSP(ctx, src, point)
	}
	var nextUpdate time.Time
	if previous.validAt(time.Now()) {
		nextUpdate = previous.until
	}
	der, cache, err := downloadCRL(ctx, v.Client, point, cache, nextUpdate)
	if err != nil {
		return nil, responseMetadata{}, err
	}
	now := time.Now()
	if der == nil {
		if !previous.validAt(now) {
			return nil, responseMetadata{}, errors.New("CRL outside its signed validity window")
		}
		return previous, cache, nil
	}
	digest := sha256.Sum256(der)
	if previous.validAt(now) && previous.hash == digest {
		return previous, cache, nil
	}
	crl, err := pki.ParseFullCRL(der, src.issuer)
	if err != nil {
		return nil, responseMetadata{}, err
	}
	now = time.Now()
	if crl.ThisUpdate.After(now) || !now.Before(crl.NextUpdate) {
		return nil, responseMetadata{}, errors.New("CRL outside its signed validity window")
	}
	return cacheList(crl), cache, nil
}

func (v *Verifier) Active() bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	return len(v.entries) > 0
}

func (v *Verifier) NextReview(ready bool) time.Duration {
	delay := ReviewInterval - requestTimeout - 5*time.Second
	if !ready {
		delay = 5 * time.Second
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	for _, state := range v.entries {
		if remaining := time.Until(state.status.NextUpdate); remaining > 0 {
			delay = min(delay, max(time.Second, remaining-time.Second))
		}
	}
	return delay
}
