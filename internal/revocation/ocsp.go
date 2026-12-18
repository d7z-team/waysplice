package revocation

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math/big"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ocsp"
)

const maxOCSPBytes = 256 << 10

func (v *Verifier) fetchOCSP(ctx context.Context, src source, point string) (*evidence, responseMetadata, error) {
	der, err := ocsp.CreateRequest(src.cert, src.issuer, &ocsp.RequestOptions{Hash: crypto.SHA256})
	if err != nil {
		return nil, responseMetadata{}, err
	}
	encoded := url.QueryEscape(base64.StdEncoding.EncodeToString(der))
	path, query, hasQuery := strings.Cut(point, "?")
	target := strings.TrimSuffix(path, "/") + "/" + encoded
	if hasQuery {
		target += "?" + query
	}
	var req *http.Request
	if len(target) <= 255 {
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	} else {
		req, err = http.NewRequestWithContext(ctx, http.MethodPost, point, bytes.NewReader(der))
	}
	if err != nil {
		return nil, responseMetadata{}, err
	}
	if req.Method == http.MethodPost {
		req.Header.Set("Content-Type", "application/ocsp-request")
	}
	req.Header.Set("Accept", "application/ocsp-response")
	sent := time.Now()
	res, err := v.Client.Do(req)
	if err != nil {
		return nil, responseMetadata{}, err
	}
	defer res.Body.Close()
	media, _, err := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if res.StatusCode != http.StatusOK || err != nil || media != "application/ocsp-response" {
		return nil, responseMetadata{}, fmt.Errorf("unexpected OCSP response: %s %s", res.Status, media)
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, maxOCSPBytes+1))
	if err != nil {
		return nil, responseMetadata{}, err
	}
	response, err := parseOCSP(data, src)
	if err != nil {
		return nil, responseMetadata{}, err
	}
	now := time.Now()
	if !response.validAt(now) {
		return nil, responseMetadata{}, errors.New("OCSP response outside its signed validity window")
	}
	header := make(http.Header)
	for _, key := range []string{"Date", "Expires", "Age", "Cache-Control", "Vary"} {
		if values := res.Header.Values(key); len(values) > 0 {
			header[key] = values
		}
	}
	cache := responseCache(point, header, sent, now)
	if res.Header.Get("Cache-Control") == "" && res.Header.Get("Expires") == "" && cache.header != nil {
		cache.fresh = response.until
	}
	return response, cache, nil
}

// Parse the signed bytes separately to bind the full CertID and ResponderID.
// x/crypto/ocsp selects by serial alone and lacks Ed25519 and ML-DSA verification.
type ocspEnvelope struct {
	Status asn1.Enumerated
	Bytes  struct {
		Type asn1.ObjectIdentifier
		Data []byte
	} `asn1:"explicit,tag:0"`
}
type basicResponse struct {
	Data         asn1.RawValue
	Algorithm    pkix.AlgorithmIdentifier
	Signature    asn1.BitString
	Certificates []asn1.RawValue `asn1:"optional,explicit,tag:0"`
}
type responseData struct {
	Version    int `asn1:"optional,explicit,tag:0,default:0"`
	Responder  asn1.RawValue
	Produced   time.Time `asn1:"generalized"`
	Responses  []singleResponse
	Extensions []pkix.Extension `asn1:"optional,explicit,tag:1"`
}
type singleResponse struct {
	ID struct {
		Hash      pkix.AlgorithmIdentifier
		Name, Key []byte
		Serial    *big.Int
	}
	Status     asn1.RawValue
	This       time.Time        `asn1:"generalized"`
	Next       time.Time        `asn1:"explicit,tag:0,generalized"`
	Extensions []pkix.Extension `asn1:"optional,explicit,tag:1"`
}

func canonicalDER[T any](data []byte, out *T) bool {
	rest, err := asn1.Unmarshal(data, out)
	if err != nil || len(rest) != 0 {
		return false
	}
	canonical, err := asn1.Marshal(*out)
	return err == nil && bytes.Equal(data, canonical)
}

func parseOCSP(der []byte, src source) (*evidence, error) {
	var envelope ocspEnvelope
	var basic basicResponse
	var data responseData
	if len(der) > maxOCSPBytes || !canonicalDER(der, &envelope) || envelope.Status != 0 ||
		!envelope.Bytes.Type.Equal(asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 1}) ||
		!canonicalDER(envelope.Bytes.Data, &basic) || basic.Signature.BitLength != 8*len(basic.Signature.Bytes) ||
		!canonicalDER(basic.Data.FullBytes, &data) || data.Version != 0 || data.Produced.After(time.Now()) ||
		len(basic.Certificates) > 8 {
		return nil, errors.New("invalid basic OCSP response")
	}
	critical := func(ext pkix.Extension) bool { return ext.Critical }
	if slices.ContainsFunc(data.Extensions, critical) {
		return nil, errors.New("unsupported critical OCSP extension")
	}
	issuer := src.issuer
	name := sha256.Sum256(issuer.RawSubject)
	key := sha256.Sum256(publicKeyBits(issuer))
	var matched *singleResponse
	for i := range data.Responses {
		item := &data.Responses[i]
		id := item.ID
		if !id.Hash.Algorithm.Equal(asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}) ||
			len(id.Hash.Parameters.FullBytes) != 0 && !bytes.Equal(id.Hash.Parameters.FullBytes, asn1.NullBytes) ||
			!bytes.Equal(id.Name, name[:]) || !bytes.Equal(id.Key, key[:]) || id.Serial.Cmp(src.cert.SerialNumber) != 0 {
			continue
		}
		if matched != nil || slices.ContainsFunc(item.Extensions, critical) {
			return nil, errors.New("ambiguous or unsupported OCSP result")
		}
		matched = item
	}
	if matched == nil || !matched.Next.After(matched.This) || data.Produced.After(matched.Next) ||
		!data.Responder.IsCompound || data.Responder.Class != asn1.ClassContextSpecific {
		return nil, errors.New("OCSP response does not cover this certificate")
	}
	signer, err := verifyResponder(basic, data, issuer)
	if err != nil {
		return nil, err
	}
	result := &evidence{
		evidenceVersion: evidenceVersion{issued: matched.This, hash: sha256.Sum256(der)},
		until:           matched.Next, der: der, size: len(der), revoked: make(map[string]bool),
	}
	if signer.NotAfter.Before(result.until) {
		result.until = signer.NotAfter
	}
	status := matched.Status
	if status.Class != asn1.ClassContextSpecific {
		return nil, errors.New("invalid OCSP status")
	}
	switch status.Tag {
	case ocsp.Good:
		if status.IsCompound || len(status.Bytes) != 0 {
			return nil, errors.New("invalid OCSP good status")
		}
	case ocsp.Revoked:
		var info struct {
			Time   time.Time       `asn1:"generalized"`
			Reason asn1.Enumerated `asn1:"optional,explicit,tag:0"`
		}
		rest, err := asn1.UnmarshalWithParams(status.FullBytes, &info, "tag:1")
		if err != nil || len(rest) > 0 || info.Time.After(time.Now()) {
			return nil, errors.New("invalid OCSP revocation")
		}
		result.revoked[src.cert.SerialNumber.String()] = true
	default:
		return nil, errors.New("unknown OCSP status")
	}
	return result, nil
}

func publicKeyBits(cert *x509.Certificate) []byte {
	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		Key       asn1.BitString
	}
	if _, err := asn1.Unmarshal(cert.RawSubjectPublicKeyInfo, &spki); err != nil {
		return nil
	}
	return spki.Key.RightAlign()
}

var signatures = map[string]x509.SignatureAlgorithm{
	"1.3.101.112":             x509.PureEd25519,
	"2.16.840.1.101.3.4.3.17": x509.MLDSA44,
	"2.16.840.1.101.3.4.3.18": x509.MLDSA65,
	"2.16.840.1.101.3.4.3.19": x509.MLDSA87,
	"1.2.840.10045.4.3.2":     x509.ECDSAWithSHA256,
	"1.2.840.10045.4.3.3":     x509.ECDSAWithSHA384,
	"1.2.840.10045.4.3.4":     x509.ECDSAWithSHA512,
	"1.2.840.113549.1.1.11":   x509.SHA256WithRSA,
	"1.2.840.113549.1.1.12":   x509.SHA384WithRSA,
	"1.2.840.113549.1.1.13":   x509.SHA512WithRSA,
}

func responseAlgorithm(id pkix.AlgorithmIdentifier) x509.SignatureAlgorithm {
	params := id.Parameters.FullBytes
	if id.Algorithm.Equal(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}) {
		// Match the RSA-PSS profiles accepted by crypto/x509. MGF1 must
		// use the message hash and the salt must be one digest long.
		var pss struct {
			Hash       pkix.AlgorithmIdentifier `asn1:"explicit,tag:0"`
			Mask       pkix.AlgorithmIdentifier `asn1:"explicit,tag:1"`
			SaltLength int                      `asn1:"explicit,tag:2"`
		}
		var maskHash pkix.AlgorithmIdentifier
		if !canonicalDER(params, &pss) || !pss.Mask.Algorithm.Equal(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 8}) ||
			!canonicalDER(pss.Mask.Parameters.FullBytes, &maskHash) || !maskHash.Algorithm.Equal(pss.Hash.Algorithm) {
			return x509.UnknownSignatureAlgorithm
		}
		for _, hash := range []pkix.AlgorithmIdentifier{pss.Hash, maskHash} {
			if b := hash.Parameters.FullBytes; len(b) > 0 && !bytes.Equal(b, asn1.NullBytes) {
				return x509.UnknownSignatureAlgorithm
			}
		}
		switch {
		case pss.Hash.Algorithm.Equal(asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}) && pss.SaltLength == 32:
			return x509.SHA256WithRSAPSS
		case pss.Hash.Algorithm.Equal(asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}) && pss.SaltLength == 48:
			return x509.SHA384WithRSAPSS
		case pss.Hash.Algorithm.Equal(asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}) && pss.SaltLength == 64:
			return x509.SHA512WithRSAPSS
		}
		return x509.UnknownSignatureAlgorithm
	}
	alg := signatures[id.Algorithm.String()]
	rsa := alg == x509.SHA256WithRSA || alg == x509.SHA384WithRSA || alg == x509.SHA512WithRSA
	if len(params) != 0 && (!rsa || !bytes.Equal(params, asn1.NullBytes)) {
		return x509.UnknownSignatureAlgorithm
	}
	return alg
}

func verifyResponder(basic basicResponse, data responseData, issuer *x509.Certificate) (*x509.Certificate, error) {
	alg := responseAlgorithm(basic.Algorithm)
	if alg == x509.UnknownSignatureAlgorithm {
		return nil, x509.ErrUnsupportedAlgorithm
	}
	candidates := []*x509.Certificate{issuer}
	for _, raw := range basic.Certificates {
		cert, err := x509.ParseCertificate(raw.FullBytes)
		if err != nil {
			return nil, err
		}
		if cert.IsCA || len(cert.UnhandledCriticalExtensions) > 0 ||
			!bytes.Equal(cert.RawIssuer, issuer.RawSubject) || cert.CheckSignatureFrom(issuer) != nil ||
			!slices.Contains(cert.ExtKeyUsage, x509.ExtKeyUsageOCSPSigning) ||
			cert.KeyUsage != 0 && cert.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
			continue
		}
		// Avoid recursive status queries. A delegate with its own status
		// endpoints needs the issuer's explicit OCSP no-check exemption.
		if len(cert.OCSPServer)+len(cert.CRLDistributionPoints) > 0 && !slices.ContainsFunc(cert.Extensions, func(ext pkix.Extension) bool {
			return ext.Id.Equal(asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 5}) && bytes.Equal(ext.Value, asn1.NullBytes)
		}) {
			continue
		}
		candidates = append(candidates, cert)
	}
	for _, cert := range candidates {
		if data.Produced.Before(cert.NotBefore) || data.Produced.After(cert.NotAfter) {
			continue
		}
		switch data.Responder.Tag {
		case 1:
			if !bytes.Equal(data.Responder.Bytes, cert.RawSubject) {
				continue
			}
		case 2:
			// RFC 6960 fixes this identifier to SHA-1 even with SHA-256 CertIDs.
			digest := sha1.Sum(publicKeyBits(cert))
			var id []byte
			if !canonicalDER(data.Responder.Bytes, &id) || !bytes.Equal(id, digest[:]) {
				continue
			}
		default:
			continue
		}
		if cert.CheckSignature(alg, basic.Data.FullBytes, basic.Signature.Bytes) == nil {
			return cert, nil
		}
	}
	return nil, errors.New("OCSP responder or signature not authorized")
}
