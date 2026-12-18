package revocation

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"gopkg.d7z.net/waysplice/pki"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ocsp"
)

func TestOCSPDelegationAndCertID(t *testing.T) {
	ca, identity := testIdentity(t)
	issuer := ca.Chain[0]
	key, err := pki.GenerateKey("p256")
	require.NoError(t, err)
	now := time.Now().UTC().Truncate(time.Second)
	for _, tc := range []struct {
		name   string
		change func(*x509.Certificate, *ocsp.Response)
		valid  bool
	}{
		{name: "delegated", valid: true},
		{name: "delegated no check", valid: true, change: func(c *x509.Certificate, _ *ocsp.Response) {
			c.OCSPServer = []string{"http://ocsp.example.org"}
			c.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 5}, Value: asn1.NullBytes}}
		}},
		{name: "recursive status", change: func(c *x509.Certificate, _ *ocsp.Response) {
			c.OCSPServer = []string{"http://ocsp.example.org"}
		}},
		{name: "wrong usage", change: func(c *x509.Certificate, _ *ocsp.Response) {
			c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		}},
		{name: "wrong key usage", change: func(c *x509.Certificate, _ *ocsp.Response) { c.KeyUsage = x509.KeyUsageKeyEncipherment }},
		{name: "expired responder", change: func(c *x509.Certificate, _ *ocsp.Response) { c.NotAfter = now.Add(-time.Hour) }},
		{name: "different serial", change: func(_ *x509.Certificate, r *ocsp.Response) { r.SerialNumber = big.NewInt(2) }},
		{name: "different CertID hash", change: func(_ *x509.Certificate, r *ocsp.Response) { r.IssuerHash = crypto.SHA1 }},
		{name: "unknown", change: func(_ *x509.Certificate, r *ocsp.Response) { r.Status = ocsp.Unknown }},
		{name: "expired", change: func(_ *x509.Certificate, r *ocsp.Response) { r.NextUpdate = now.Add(-time.Minute) }},
		{name: "missing next update", change: func(_ *x509.Certificate, r *ocsp.Response) { r.NextUpdate = time.Time{} }},
		{name: "future", change: func(_ *x509.Certificate, r *ocsp.Response) { r.ThisUpdate = now.Add(time.Minute) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tmpl := &x509.Certificate{
				SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "responder"},
				KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning},
				NotBefore: now.Add(-2 * time.Hour), NotAfter: now.Add(time.Hour),
			}
			response := ocsp.Response{
				IssuerHash: crypto.SHA256, SerialNumber: identity.Leaf.SerialNumber, Status: ocsp.Good,
				ThisUpdate: now.Add(-2 * time.Minute), NextUpdate: now.Add(30 * time.Minute),
			}
			if tc.change != nil {
				tc.change(tmpl, &response)
			}
			der, err := x509.CreateCertificate(rand.Reader, tmpl, issuer, key.Public(), ca.Signer)
			require.NoError(t, err)
			responder, err := x509.ParseCertificate(der)
			require.NoError(t, err)
			response.Certificate = responder
			reply, err := ocsp.CreateResponse(issuer, responder, response, key)
			require.NoError(t, err)
			src := source{issuer: issuer, cert: identity.Leaf}
			parsed, err := parseOCSP(reply, src)
			if tc.valid {
				require.NoError(t, err)
				require.True(t, parsed.validAt(now))
				other, _ := testIdentity(t)
				wrong, err := ocsp.CreateResponse(other.Chain[0], responder, response, key)
				require.NoError(t, err)
				_, err = parseOCSP(wrong, src)
				require.Error(t, err, "same serial and valid signature for a different issuer")
				_, err = parseOCSP(append(reply, 0), src)
				require.Error(t, err)
				wrong, err = ocsp.CreateResponse(issuer, issuer, response, key)
				require.NoError(t, err)
				_, err = parseOCSP(wrong, src)
				require.Error(t, err, "mismatched responder ID")
			} else {
				require.True(t, err != nil || !parsed.validAt(now))
			}
		})
	}
}

func TestOCSPDirectSignatureAlgorithms(t *testing.T) {
	for _, tc := range []struct {
		algorithm string
		oid       asn1.ObjectIdentifier
		hash      crypto.Hash
	}{
		{"ed25519", asn1.ObjectIdentifier{1, 3, 101, 112}, 0},
		{"ml-dsa-44", asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17}, 0},
		{"ml-dsa-65", asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}, 0},
		{"ml-dsa-87", asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19}, 0},
		{"p256", asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}, crypto.SHA256},
		{"rsa", asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}, crypto.SHA256},
		{"rsa-pss", asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}, crypto.SHA256},
	} {
		t.Run(tc.algorithm, func(t *testing.T) {
			var profile pki.CAProfile
			var opts crypto.SignerOpts = tc.hash
			if tc.algorithm == "rsa-pss" {
				profile.SignatureAlgorithm = x509.SHA256WithRSAPSS
				opts = &rsa.PSSOptions{Hash: tc.hash, SaltLength: rsa.PSSSaltLengthEqualsHash}
			}
			key, err := pki.GenerateKey(strings.TrimSuffix(tc.algorithm, "-pss"))
			require.NoError(t, err)
			now := time.Now().UTC().Truncate(time.Second)
			profile.Subject.CommonName = "Authority"
			profile.NotBefore, profile.NotAfter = now.Add(-time.Hour), now.Add(time.Hour)
			ca, err := pki.CreateRoot(key, profile)
			require.NoError(t, err)
			src := source{issuer: ca, cert: &x509.Certificate{SerialNumber: big.NewInt(8)}}
			var item singleResponse
			item.ID.Serial = src.cert.SerialNumber
			item.ID.Hash.Algorithm = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
			nameHash := sha256.Sum256(ca.RawSubject)
			keyHash := sha256.Sum256(publicKeyBits(ca))
			item.ID.Name, item.ID.Key = nameHash[:], keyHash[:]
			item.This, item.Next = now, now.Add(time.Minute)
			item.Status = asn1.RawValue{Class: 2, Tag: 0}
			byKey := sha1.Sum(publicKeyBits(ca))
			id, err := asn1.Marshal(byKey[:])
			require.NoError(t, err)
			body, err := asn1.Marshal(responseData{Responder: asn1.RawValue{Class: 2, Tag: 2, IsCompound: true, Bytes: id}, Produced: now, Responses: []singleResponse{item}})
			require.NoError(t, err)
			var wrapper struct {
				TBS       asn1.RawValue
				Algorithm pkix.AlgorithmIdentifier
				Signature asn1.BitString
			}
			_, err = asn1.Unmarshal(ca.Raw, &wrapper)
			require.NoError(t, err)
			require.Equal(t, tc.oid, wrapper.Algorithm.Algorithm)
			sig, err := crypto.SignMessage(key, rand.Reader, body, opts)
			require.NoError(t, err)
			var envelope ocspEnvelope
			envelope.Bytes.Type = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 1}
			envelope.Bytes.Data, err = asn1.Marshal(basicResponse{
				Data:      asn1.RawValue{FullBytes: body},
				Algorithm: wrapper.Algorithm, Signature: asn1.BitString{Bytes: sig, BitLength: len(sig) * 8},
			})
			require.NoError(t, err)
			reply, err := asn1.Marshal(envelope)
			require.NoError(t, err)
			_, err = parseOCSP(reply, src)
			require.NoError(t, err)
			reply[len(reply)-1] ^= 1
			_, err = parseOCSP(reply, src)
			require.Error(t, err)
		})
	}
}

func TestChaosOCSPFallbackAndWithdrawal(t *testing.T) {
	key, err := pki.GenerateKey("p256")
	require.NoError(t, err)
	now := time.Now().UTC().Truncate(time.Second)
	ca, err := pki.CreateRoot(key, pki.CAProfile{Subject: pkix.Name{CommonName: "issuer"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)})
	require.NoError(t, err)
	cert := &x509.Certificate{SerialNumber: big.NewInt(4)}
	chain := []*x509.Certificate{cert, ca}
	crl, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: now, NextUpdate: now.Add(time.Hour)}, ca, key)
	require.NoError(t, err)
	var reply atomic.Pointer[[]byte]
	publish := func(status int) {
		data, err := ocsp.CreateResponse(ca, ca, ocsp.Response{
			IssuerHash: crypto.SHA256, SerialNumber: cert.SerialNumber,
			Status: status, ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(time.Hour), RevokedAt: now,
		}, key)
		require.NoError(t, err)
		reply.Store(&data)
	}
	var get, post, lists atomic.Int32
	expected, err := ocsp.CreateRequest(cert, ca, &ocsp.RequestOptions{Hash: crypto.SHA256})
	require.NoError(t, err)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/list" {
			lists.Add(1)
			w.Header().Set("Cache-Control", "max-age=300")
			_, _ = w.Write(crl)
			return
		}
		var payload []byte
		if r.Method == http.MethodGet {
			get.Add(1)
			payload, _ = base64.StdEncoding.DecodeString(strings.TrimPrefix(r.URL.Path, "/check/"))
		} else if r.Header.Get("Content-Type") == "application/ocsp-request" {
			post.Add(1)
			payload, _ = io.ReadAll(r.Body)
		}
		if !bytes.Equal(payload, expected) {
			t.Error("wrong OCSP request")
		}
		if data := reply.Load(); data != nil {
			w.Header().Set("Content-Type", "application/ocsp-response")
			_, _ = w.Write(*data)
		} else {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	defer server.Close()
	cert.OCSPServer = []string{server.URL + "/check"}
	dir := t.TempDir()
	v := NewVerifier(server.Client(), dir)
	publish(ocsp.Unknown)
	_, err = v.Check(t.Context(), chain)
	require.Error(t, err)
	cert.CRLDistributionPoints = []string{server.URL + "/list"}
	_, err = v.Check(t.Context(), chain)
	require.NoError(t, err)
	require.EqualValues(t, 1, lists.Load())
	publish(ocsp.Good)
	v.Recheck()
	_, err = v.Check(t.Context(), chain)
	require.NoError(t, err)
	require.EqualValues(t, 3, get.Load())
	require.EqualValues(t, 1, lists.Load())
	// An independent ECDSA signature over the same status is a valid refresh.
	publish(ocsp.Good)
	v.Recheck()
	_, err = v.Check(t.Context(), chain)
	require.NoError(t, err)
	require.EqualValues(t, 4, get.Load())
	require.EqualValues(t, 1, lists.Load())
	cert.OCSPServer = []string{server.URL + "/" + strings.Repeat("x", 190)}
	publish(ocsp.Revoked)
	v.Recheck()
	_, err = v.Check(t.Context(), chain)
	require.ErrorIs(t, err, ErrRevoked)
	require.EqualValues(t, 1, post.Load())
	reply.Store(nil)
	restarted := NewVerifier(server.Client(), dir)
	_, err = restarted.Check(t.Context(), chain)
	require.ErrorIs(t, err, ErrRevoked)
	require.EqualValues(t, 1, lists.Load())
}
