// Package demo prepares ephemeral credentials and loopback sockets for the examples.
package demo

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/pki"
)

// NewIssuers creates the ordinary root and its demo cluster authority.
func NewIssuers() (root, cluster pki.Issuer, err error) {
	key, err := pki.GenerateKey("ed25519")
	if err != nil {
		return root, cluster, err
	}
	now := time.Now()
	anchor, err := pki.CreateRoot(key, pki.CAProfile{Subject: pkix.Name{CommonName: "Demo Root"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), MaxPathLen: 2})
	if err != nil {
		return root, cluster, err
	}
	root = pki.Issuer{Chain: []*x509.Certificate{anchor}, Signer: key}
	key, err = pki.GenerateKey("ed25519")
	if err != nil {
		return root, cluster, err
	}
	csr, err := pki.CreateCSR(key, pkix.Name{})
	if err != nil {
		return root, cluster, err
	}
	cert, err := root.IssueCA(csr, pki.CAProfile{
		Scope: &pki.Scope{
			Network: "demo", Cluster: true,
			RoutedPrefixes: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")},
			AnycastPools:   []netip.Prefix{netip.MustParsePrefix("10.13.0.192/27")},
		},
		PermittedIPs: []netip.Prefix{netip.MustParsePrefix("10.13.0.0/24"), netip.MustParsePrefix("fd13::/64")},
		MaxPathLen:   1, Subject: pkix.Name{CommonName: "Demo CA"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
	}, sha256.Sum256(csr.RawSubjectPublicKeyInfo))
	if err != nil {
		return root, cluster, err
	}
	return root, pki.Issuer{Chain: []*x509.Certificate{cert, anchor}, Signer: key}, nil
}

// GrantProfile builds the issuer's authorization from the approved key and addresses.
func GrantProfile(approved crypto.PublicKey, v4, v6 netip.Addr, routes []netip.Prefix) (pki.GrantProfile, error) {
	id, err := pki.NewPeerID(approved)
	if err != nil {
		return pki.GrantProfile{}, err
	}
	now := time.Now()
	return pki.GrantProfile{
		PublicKeyHash: id, IPv4: v4, IPv6: v6,
		Scope:     pki.Scope{Network: "demo", RoutedPrefixes: routes},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(30 * time.Minute),
	}, nil
}

// CredentialFiles returns the four PEM files of a demo deployment.
func CredentialFiles(auth waysplice.AuthOptions) (map[string][]byte, error) {
	key, err := x509.MarshalPKCS8PrivateKey(auth.Certificates.Node.PrivateKey)
	if err != nil {
		return nil, err
	}
	files := map[string][]byte{"pki/node.key": pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})}
	for name, chain := range map[string][][]byte{"pki/root.pem": {auth.RootCA.Raw}, "pki/node.pem": auth.Certificates.Node.Certificate, "pki/grant.pem": auth.Certificates.Grant} {
		var buf bytes.Buffer
		for _, der := range chain {
			if err := pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: der}); err != nil {
				return nil, err
			}
		}
		files[name] = buf.Bytes()
	}
	return files, nil
}

// WriteCredentials writes freshly issued demo credentials under dir/pki.
func WriteCredentials(dir string, auth waysplice.AuthOptions) error {
	if err := os.MkdirAll(filepath.Join(dir, "pki"), 0o700); err != nil {
		return err
	}
	files, err := CredentialFiles(auth)
	if err != nil {
		return err
	}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			return err
		}
	}
	return nil
}
