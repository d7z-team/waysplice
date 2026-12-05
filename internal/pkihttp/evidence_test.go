package pkihttp

import (
	"crypto/rand"
	"crypto/x509"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestChaosEvidenceRestartAndPrunedHistory(t *testing.T) {
	ca, _ := testRenewalIdentity(t)
	now := time.Now().UTC().Truncate(time.Second)
	makeList := func(number int64, revoked bool) []byte {
		list := &x509.RevocationList{Number: big.NewInt(number), ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(time.Hour)}
		if revoked {
			list.RevokedCertificateEntries = []x509.RevocationListEntry{{SerialNumber: big.NewInt(9), RevocationTime: now.Add(-time.Minute)}}
		}
		der, err := x509.CreateRevocationList(rand.Reader, list, ca.Chain[0], ca.Signer)
		require.NoError(t, err)
		return der
	}
	var requests atomic.Int32
	der := makeList(1, true)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.Header().Set("Cache-Control", "max-age=3600")
		_, _ = w.Write(der)
	}))
	defer server.Close()
	cert := &x509.Certificate{SerialNumber: big.NewInt(10), CRLDistributionPoints: []string{server.URL}}
	chain := []*x509.Certificate{cert, ca.Chain[0]}
	dir := t.TempDir()
	first := NewVerifier(server.Client())
	require.NoError(t, first.Configure(nil, dir))
	_, err := first.Check(t.Context(), chain, false)
	require.NoError(t, err)
	require.EqualValues(t, 1, requests.Load())
	restarted := NewVerifier(server.Client())
	require.NoError(t, restarted.Configure(nil, dir))
	_, err = restarted.Check(t.Context(), chain, false)
	require.NoError(t, err)
	require.EqualValues(t, 1, requests.Load(), "restart must preserve original HTTP freshness")
	der = makeList(2, false)
	require.NoError(t, restarted.Configure(nil, dir))
	restarted.Recheck()
	_, err = restarted.Check(t.Context(), chain, false)
	require.NoError(t, err)
	require.EqualValues(t, 2, requests.Load(), "explicit review must survive disk metadata reload")
	require.Equal(t, "2", restarted.Status()[0].Number)
	cert.SerialNumber = big.NewInt(9)
	_, err = restarted.Check(t.Context(), chain, true)
	require.ErrorIs(t, err, ErrRevoked, "pruning cannot resurrect known withdrawals")
	again := NewVerifier(server.Client())
	require.NoError(t, again.Configure(nil, dir))
	_, err = again.Check(t.Context(), chain, true)
	require.ErrorIs(t, err, ErrRevoked)
}

func TestLocalCRLWithoutDistributionPoint(t *testing.T) {
	ca, _ := testRenewalIdentity(t)
	now := time.Now().UTC().Truncate(time.Second)
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(time.Hour)}, ca.Chain[0], ca.Signer)
	require.NoError(t, err)
	verifier := NewVerifier(nil)
	require.NoError(t, verifier.Configure([][]byte{der}, t.TempDir()))
	_, err = verifier.Check(t.Context(), []*x509.Certificate{{SerialNumber: big.NewInt(10)}, ca.Chain[0]}, false)
	require.NoError(t, err)
	expired, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(2), ThisUpdate: now.Add(-2 * time.Hour), NextUpdate: now.Add(-time.Hour), RevokedCertificateEntries: []x509.RevocationListEntry{{SerialNumber: big.NewInt(10), RevocationTime: now.Add(-2 * time.Hour)}}}, ca.Chain[0], ca.Signer)
	require.NoError(t, err)
	verifier = NewVerifier(nil)
	require.NoError(t, verifier.Configure([][]byte{expired}, ""))
	_, err = verifier.Check(t.Context(), []*x509.Certificate{{SerialNumber: big.NewInt(10)}, ca.Chain[0]}, true)
	require.ErrorIs(t, err, ErrRevoked)
}

func TestChaosLocalEvidenceWinsOverInflightDownload(t *testing.T) {
	ca, _ := testRenewalIdentity(t)
	now := time.Now().UTC().Truncate(time.Second)
	makeList := func(number int64, withdraw bool) []byte {
		list := &x509.RevocationList{Number: big.NewInt(number), ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(time.Hour)}
		if withdraw {
			list.RevokedCertificateEntries = []x509.RevocationListEntry{{SerialNumber: big.NewInt(9), RevocationTime: now.Add(-time.Minute)}}
		}
		der, err := x509.CreateRevocationList(rand.Reader, list, ca.Chain[0], ca.Signer)
		require.NoError(t, err)
		return der
	}
	old, current := makeList(1, false), makeList(2, true)
	started, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { close(started); <-release; _, _ = w.Write(old) }))
	defer server.Close()
	defer unblock()
	dir := t.TempDir()
	verifier := NewVerifier(server.Client())
	require.NoError(t, verifier.Configure(nil, dir))
	chain := []*x509.Certificate{{SerialNumber: big.NewInt(9), CRLDistributionPoints: []string{server.URL}}, ca.Chain[0]}
	done := make(chan error, 1)
	go func() { _, err := verifier.Check(t.Context(), chain, false); done <- err }()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("download did not start")
	}
	require.NoError(t, verifier.Configure([][]byte{current}, dir))
	_, err := verifier.Check(t.Context(), chain, false)
	require.ErrorIs(t, err, ErrRevoked)
	unblock()
	require.ErrorIs(t, <-done, ErrRevoked)
	require.Equal(t, "2", verifier.Status()[0].Number)
	chain[0].SerialNumber = big.NewInt(10)
	chain[0].CRLDistributionPoints = nil
	_, err = verifier.Check(t.Context(), chain, false)
	require.NoError(t, err, "a failed older download must preserve current local evidence")
	chain[0].SerialNumber = big.NewInt(9)
	restarted := NewVerifier(server.Client())
	require.NoError(t, restarted.Configure(nil, dir))
	_, err = restarted.Check(t.Context(), chain, true)
	require.ErrorIs(t, err, ErrRevoked)
}

func TestEvidenceSurvivesEviction(t *testing.T) {
	ca, _ := testRenewalIdentity(t)
	now := time.Now().UTC().Truncate(time.Second)
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(time.Hour)}, ca.Chain[0], ca.Signer)
	require.NoError(t, err)
	for _, source := range []string{"local", "disk"} {
		t.Run(source, func(t *testing.T) {
			v := NewVerifier(nil)
			dir := t.TempDir()
			require.NoError(t, v.Configure([][]byte{der}, dir))
			chain := []*x509.Certificate{{SerialNumber: big.NewInt(10)}, ca.Chain[0]}
			_, err := v.Check(t.Context(), chain, false)
			require.NoError(t, err)
			if source == "disk" {
				require.NoError(t, v.Configure(nil, dir))
				_, err = v.Check(t.Context(), chain, false)
				require.NoError(t, err)
			}
			v.mu.Lock()
			evicted := v.evictIdle(now)
			v.mu.Unlock()
			require.True(t, evicted)
			_, err = v.Check(t.Context(), chain, false)
			require.NoError(t, err)
			require.Equal(t, "1", v.Status()[0].Number)
		})
	}
}

func TestChaosEvidencePersistenceRecovery(t *testing.T) {
	ca, _ := testRenewalIdentity(t)
	now := time.Now().UTC().Truncate(time.Second)
	var publication atomic.Pointer[[]byte]
	baseline, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(time.Hour)}, ca.Chain[0], ca.Signer)
	require.NoError(t, err)
	publication.Store(&baseline)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Cache-Control", "max-age=3600")
		_, _ = w.Write(*publication.Load())
	}))
	defer server.Close()
	dir := filepath.Join(t.TempDir(), "cache")
	v := NewVerifier(server.Client())
	require.NoError(t, v.Configure(nil, dir))
	chain := []*x509.Certificate{{SerialNumber: big.NewInt(9), CRLDistributionPoints: []string{server.URL}}, ca.Chain[0]}
	_, err = v.Check(t.Context(), chain, false)
	require.NoError(t, err)
	next, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(2), ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(time.Hour), RevokedCertificateEntries: []x509.RevocationListEntry{{SerialNumber: big.NewInt(9), RevocationTime: now.Add(-time.Minute)}}}, ca.Chain[0], ca.Signer)
	require.NoError(t, err)
	publication.Store(&next)
	require.NoError(t, os.Rename(dir, dir+".saved"))
	require.NoError(t, os.WriteFile(dir, []byte("unavailable"), 0o600))
	v.Recheck()
	_, err = v.Check(t.Context(), chain, false)
	require.Error(t, err)
	chain[0].CRLDistributionPoints = nil
	_, err = v.Check(t.Context(), chain, true)
	require.ErrorIs(t, err, ErrRevoked)
	chain[0].SerialNumber = big.NewInt(10)
	_, err = v.Check(t.Context(), chain, true)
	require.ErrorIs(t, err, errCapacity, "cache durability must recover before admission")
	require.NoError(t, v.Configure([][]byte{baseline}, ""))
	_, err = v.Check(t.Context(), chain, true)
	require.ErrorIs(t, err, errCapacity, "switching to an older local source cannot undo an observed version")
	require.NoError(t, os.Remove(dir))
	require.NoError(t, os.Rename(dir+".saved", dir))
	require.NoError(t, v.Configure(nil, dir))
	pruned, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(3), ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(time.Hour)}, ca.Chain[0], ca.Signer)
	require.NoError(t, err)
	publication.Store(&pruned)
	chain[0].CRLDistributionPoints = []string{server.URL}
	_, err = v.Check(t.Context(), chain, false)
	require.NoError(t, err)
	chain[0].SerialNumber = big.NewInt(9)
	_, err = v.Check(t.Context(), chain, true)
	require.ErrorIs(t, err, ErrRevoked)
	restarted := NewVerifier(server.Client())
	require.NoError(t, restarted.Configure(nil, dir))
	chain[0].CRLDistributionPoints = nil
	_, err = restarted.Check(t.Context(), chain, true)
	require.ErrorIs(t, err, ErrRevoked)
}
