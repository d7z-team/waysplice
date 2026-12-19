package revocation

import (
	"crypto/rand"
	"crypto/x509"
	"encoding/binary"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestChaosEvidenceRestartAndPrunedHistory(t *testing.T) {
	ca, _ := testIdentity(t)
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
	first := NewVerifier(server.Client(), dir)
	_, err := first.Check(t.Context(), chain)
	require.NoError(t, err)
	require.EqualValues(t, 1, requests.Load())
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, entries, 1)
	path := filepath.Join(dir, entries[0].Name())
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, len(der), int(binary.BigEndian.Uint32(raw)))
	require.Equal(t, der, raw[8:8+len(der)])
	require.NotContains(t, string(raw[8+len(der):]), "Withdrawn")
	for _, bad := range [][]byte{raw[:7], raw[:len(raw)-1], append(raw, 0), binary.BigEndian.AppendUint64(nil, ^uint64(0))} {
		require.NoError(t, os.WriteFile(path, bad, 0o600))
		_, err = NewVerifier(server.Client(), dir).Check(t.Context(), chain)
		require.Error(t, err)
	}
	require.NoError(t, os.WriteFile(path, raw, 0o600))
	restarted := NewVerifier(server.Client(), dir)
	other := &cacheEntry{validUntil: ca.Chain[0].NotAfter, list: &evidence{size: 64 << 20}}
	restarted.entries[[32]byte{}] = other
	_, err = restarted.Check(t.Context(), chain)
	require.ErrorIs(t, err, errCapacity)
	other.validUntil = now
	_, err = restarted.Check(t.Context(), chain)
	require.NoError(t, err)
	require.EqualValues(t, 1, requests.Load(), "restart must preserve original HTTP freshness")
	der = makeList(2, false)
	restarted.Recheck()
	_, err = restarted.Check(t.Context(), chain)
	require.NoError(t, err)
	require.EqualValues(t, 2, requests.Load(), "explicit review must survive disk metadata reload")
	require.Equal(t, "2", restarted.Status()[0].Number)
	cert.SerialNumber = big.NewInt(9)
	_, err = restarted.Check(t.Context(), chain)
	require.ErrorIs(t, err, ErrRevoked, "pruning cannot resurrect known withdrawals")
	again := NewVerifier(server.Client(), dir)
	_, err = again.Check(t.Context(), chain)
	require.ErrorIs(t, err, ErrRevoked)
}

func TestChaosEvidencePersistenceRecovery(t *testing.T) {
	ca, _ := testIdentity(t)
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
	v := NewVerifier(server.Client(), dir)
	chain := []*x509.Certificate{{SerialNumber: big.NewInt(9), CRLDistributionPoints: []string{server.URL}}, ca.Chain[0]}
	_, err = v.Check(t.Context(), chain)
	require.NoError(t, err)
	next, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(2), ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(time.Hour), RevokedCertificateEntries: []x509.RevocationListEntry{{SerialNumber: big.NewInt(9), RevocationTime: now.Add(-time.Minute)}}}, ca.Chain[0], ca.Signer)
	require.NoError(t, err)
	publication.Store(&next)
	require.NoError(t, os.Rename(dir, dir+".saved"))
	require.NoError(t, os.WriteFile(dir, []byte("unavailable"), 0o600))
	v.Recheck()
	_, err = v.Check(t.Context(), chain)
	require.Error(t, err)
	_, err = v.Check(t.Context(), chain)
	require.ErrorIs(t, err, ErrRevoked)
	chain[0].SerialNumber = big.NewInt(10)
	_, err = v.Check(t.Context(), chain)
	require.ErrorIs(t, err, errCapacity, "cache durability must recover before admission")
	require.NoError(t, os.Remove(dir))
	require.NoError(t, os.Rename(dir+".saved", dir))
	pruned, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(3), ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(time.Hour)}, ca.Chain[0], ca.Signer)
	require.NoError(t, err)
	publication.Store(&pruned)
	chain[0].CRLDistributionPoints = []string{server.URL}
	_, err = v.Check(t.Context(), chain)
	require.NoError(t, err)
	chain[0].SerialNumber = big.NewInt(9)
	_, err = v.Check(t.Context(), chain)
	require.ErrorIs(t, err, ErrRevoked)
	restarted := NewVerifier(server.Client(), dir)
	_, err = restarted.Check(t.Context(), chain)
	require.ErrorIs(t, err, ErrRevoked)
}
