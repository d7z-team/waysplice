package e2e_test

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gopkg.d7z.net/waysplice/internal/testutil"
	"gopkg.d7z.net/waysplice/pki"

	"github.com/stretchr/testify/require"
)

func TestChaosRevocationMirrorRecovery(t *testing.T) {
	l := newLab(t)
	var mu sync.Mutex
	lists := make(map[string][]byte)
	var externalDown, primaryDown atomic.Bool
	var externalHits, primaryHits atomic.Int32
	handler := func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil {
			externalHits.Add(1)
			if externalDown.Load() {
				http.Error(w, "offline", http.StatusServiceUnavailable)
				return
			}
		} else {
			primaryHits.Add(1)
			if primaryDown.Load() {
				http.Error(w, "offline", http.StatusServiceUnavailable)
				return
			}
		}
		mu.Lock()
		data := lists[r.URL.Path]
		mu.Unlock()
		if len(data) == 0 {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Cache-Control", "max-age=600")
		_, _ = w.Write(data)
	}
	external := testutil.HTTPS(t, http.HandlerFunc(handler))
	primary := httptest.NewServer(http.HandlerFunc(handler))
	t.Cleanup(primary.Close)
	primaryDown.Store(true)
	primaryBase := primary.URL
	l.root.CRLURLs = []string{primaryBase + "/root", external.URL + "/root"}
	template := *l.issuer.Chain[0]
	// Replace the distribution point while preserving the cluster scope extension.
	template.ExtraExtensions = nil
	for _, extension := range l.issuer.Chain[0].Extensions {
		if !extension.Id.Equal([]int{2, 5, 29, 31}) {
			template.ExtraExtensions = append(template.ExtraExtensions, extension)
		}
	}
	template.CRLDistributionPoints = l.root.CRLURLs
	der, err := x509.CreateCertificate(rand.Reader, &template, l.root.Chain[0], l.issuer.Chain[0].PublicKey, l.root.Signer)
	require.NoError(t, err)
	l.issuer.Chain[0], err = x509.ParseCertificate(der)
	require.NoError(t, err)
	l.issuer.CRLURLs = []string{primaryBase + "/cluster", external.URL + "/cluster"}
	publish := func(number int64, expired bool) {
		t.Helper()
		for path, issuer := range map[string]pki.Issuer{"/root": l.root, "/cluster": l.issuer} {
			next := time.Now().Add(time.Hour)
			if expired {
				next = time.Now().Add(-time.Minute)
			}
			der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(number), ThisUpdate: time.Now().Add(-time.Hour), NextUpdate: next}, issuer.Chain[0], issuer.Signer)
			require.NoError(t, err)
			mu.Lock()
			lists[path] = der
			mu.Unlock()
		}
	}
	publish(1, false)
	a := l.host("wan", "192.0.2.1", "", "udp", true)
	b := l.host("wan", "192.0.2.2", "", "udp", true)
	for _, h := range []*host{a, b} {
		physical := h.options.Transport.DialTCP
		h.options.Transport.DialTCP = func(ctx context.Context, network, address string) (net.Conn, error) {
			if address == external.Listener.Addr().String() || address == primary.Listener.Addr().String() {
				return (&net.Dialer{}).DialContext(ctx, network, address)
			}
			return physical(ctx, network, address)
		}
	}
	l.start()
	require.Eventually(t, func() bool { return a.node.ControlStatus().Ready && b.node.ControlStatus().Ready }, 5*time.Second, 10*time.Millisecond)
	require.Positive(t, externalHits.Load(), "bootstrap must use external HTTPS")
	require.Positive(t, primaryHits.Load())
	require.Eventually(t, func() bool { return a.node.ConnectPeer(t.Context(), b.ip) == nil }, 5*time.Second, 20*time.Millisecond)
	waitPath(t, a, b, "udp")
	externalDown.Store(true)
	require.NoError(t, a.node.Revalidate(t.Context()))
	require.True(t, a.node.ControlStatus().Ready, "signed evidence survives a temporary outage")
	publish(2, true)
	primaryDown.Store(false)
	require.NoError(t, a.node.Revalidate(t.Context()))
	require.True(t, a.node.ControlStatus().Ready)
	for _, state := range a.node.RevocationStatus() {
		require.Equal(t, "1", state.Number)
	}
	publish(3, false)
	require.NoError(t, a.node.Revalidate(t.Context()))
	for _, state := range a.node.RevocationStatus() {
		require.True(t, strings.HasPrefix(state.URL, primaryBase))
		require.Equal(t, "3", state.Number)
	}
	waitPath(t, a, b, "udp")
}
