package issuer

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"gopkg.d7z.net/waysplice/internal/atomicfile"
	"gopkg.d7z.net/waysplice/internal/pkihttp"
	"gopkg.d7z.net/waysplice/pki"

	"github.com/stretchr/testify/require"
)

func TestStateLockCancellation(t *testing.T) {
	ca := rootIssuer(t)
	s := newTestStore(t, Options{Authority: ca})
	f, err := os.OpenFile(filepath.Join(s.dir, ".lock"), os.O_RDWR, 0o600)
	require.NoError(t, err)
	defer func() { _ = f.Close() }()
	require.NoError(t, lockFile(t.Context(), f))
	defer func() { _ = unlockFile(f) }()
	for name, operation := range map[string]func(context.Context) error{
		"open": func(ctx context.Context) error {
			opened, e := Open(ctx, s.dir, Options{Authority: ca})
			if opened != nil {
				opened.Close()
			}
			return e
		},
		"read":     func(ctx context.Context) error { _, e := ReadStatus(ctx, s.dir, ca.Chain); return e },
		"maintain": s.Maintain,
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 40*time.Millisecond)
			defer cancel()
			require.ErrorIs(t, operation(ctx), context.DeadlineExceeded)
		})
	}
	require.NoError(t, unlockFile(f))
	s.gate <- struct{}{}
	ctx, cancel := context.WithTimeout(t.Context(), 40*time.Millisecond)
	defer cancel()
	_, err = s.CRL(ctx, false)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	<-s.gate
	_, err = s.CRL(t.Context(), false)
	require.NoError(t, err)
}

func TestHistoricalStatusLeavesPendingState(t *testing.T) {
	key, err := pki.GenerateKey("ed25519")
	require.NoError(t, err)
	root, err := pki.CreateRoot(key, pki.CAProfile{Subject: pkix.Name{CommonName: "Historical CA"}, NotBefore: time.Now().Add(-2 * time.Hour), NotAfter: time.Now().Add(-time.Hour)})
	require.NoError(t, err)
	dir := filepath.Join(t.TempDir(), "state")
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "records"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(dir, ".lock"), nil, 0o600))
	require.NoError(t, atomicfile.Write(filepath.Join(dir, "ca.pem"), ChainPEM([]*x509.Certificate{root}, true)))
	first := record{Sequence: 1, Action: "initialize", Time: root.NotBefore}
	data, err := json.Marshal(first)
	require.NoError(t, err)
	require.NoError(t, atomicfile.Write(filepath.Join(dir, recordName(1)), data))
	metadata, err := json.Marshal(head{Sequence: 1, Hash: pkihttp.Fingerprint(data)})
	require.NoError(t, err)
	require.NoError(t, atomicfile.Write(filepath.Join(dir, "head.json"), metadata))
	pending := []byte(`{"sequence":2,"action":"renew"}`)
	require.NoError(t, atomicfile.Write(filepath.Join(dir, "intent.json"), pending))
	receipts, err := ReadStatus(t.Context(), dir, []*x509.Certificate{root})
	require.NoError(t, err)
	require.Len(t, receipts, 1)
	require.Equal(t, "initialize", receipts[0].Action)
	preserved, err := os.ReadFile(filepath.Join(dir, "intent.json"))
	require.NoError(t, err)
	require.Equal(t, pending, preserved)
	require.NoError(t, atomicfile.Write(filepath.Join(dir, "head.json"), []byte(`{"sequence":1,"hash":"invalid"}`)))
	_, err = ReadStatus(t.Context(), dir, []*x509.Certificate{root})
	require.Error(t, err)
}

func TestIssuanceParametersAndCancellation(t *testing.T) {
	ca := rootIssuer(t)
	s := newTestStore(t, Options{Authority: ca})
	key, err := pki.GenerateKey("ed25519")
	require.NoError(t, err)
	csr, err := pki.CreateCSR(key, pkix.Name{})
	require.NoError(t, err)
	request := IssueRequest{Role: pkihttp.Identity, CSR: csr, Approved: sha256.Sum256(csr.RawSubjectPublicKeyInfo), Profile: pki.CAProfile{NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}}
	records, err := s.Status(t.Context())
	require.NoError(t, err)
	for _, configure := range []func(*IssueRequest){
		func(r *IssueRequest) { r.Profile.Scope = &pki.Scope{Network: "ignored"} },
		func(r *IssueRequest) { r.Profile.MaxPathLen = 1 },
		func(r *IssueRequest) { r.Profile.SignatureAlgorithm = x509.PureEd25519 },
		func(r *IssueRequest) { r.Role = "invalid" },
	} {
		invalid := request
		configure(&invalid)
		_, err = s.Issue(t.Context(), invalid)
		require.Error(t, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = s.Issue(ctx, request)
	require.ErrorIs(t, err, context.Canceled)
	current, err := s.Status(t.Context())
	require.NoError(t, err)
	require.Equal(t, records, current)
	ctx, cancel = context.WithCancel(t.Context())
	defer cancel()
	s.fault = func(boundary string) error {
		if boundary == "intent" {
			cancel()
		}
		return nil
	}
	data, err := s.Issue(ctx, request)
	require.NoError(t, err)
	require.NotEmpty(t, data)
	current, err = s.Status(t.Context())
	require.NoError(t, err)
	require.Len(t, current, len(records)+1)
}
