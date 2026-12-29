// Command pki issues and verifies a node identity and a dual-stack cluster grant in memory.
package main

import (
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"log"
	"net/netip"
	"time"

	"gopkg.d7z.net/waysplice/examples/demo"
	"gopkg.d7z.net/waysplice/pki"
	"gopkg.d7z.net/waysplice/service"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	authority, issuer, err := demo.NewIssuers()
	if err != nil {
		return fmt.Errorf("create CA: %w", err)
	}
	clusterCA := issuer.Chain[0]
	cluster, err := pki.ReadClusterCA(clusterCA)
	if err != nil {
		return err
	}
	template := []byte("interface: {mode: vpn}\ntransport: {listen: {automatic: true}}\n")
	if _, err := service.InspectClusterTemplate(template, cluster); err != nil {
		return fmt.Errorf("validate cluster template: %w", err)
	}
	siteKey, err := pki.GenerateKey("ml-dsa-87")
	if err != nil {
		return err
	}
	siteCSR, err := pki.CreateCSR(siteKey, pkix.Name{CommonName: "Demo site"})
	if err != nil {
		return err
	}
	siteID, err := pki.NewPeerID(siteKey.Public())
	if err != nil {
		return err
	}
	site, err := issuer.IssueCA(siteCSR, pki.CAProfile{
		Subject: siteCSR.Subject, NotBefore: clusterCA.NotBefore, NotAfter: clusterCA.NotAfter,
		PermittedIPs: []netip.Prefix{netip.MustParsePrefix("10.13.0.0/27"), netip.MustParsePrefix("fd13::/120")},
		Scope:        &pki.Scope{Network: "demo", Groups: []string{"Clients", "Ops"}},
	}, siteID)
	if err != nil {
		return err
	}
	siteIssuer := pki.Issuer{Chain: pki.IssuedChain(site, issuer.Chain), Signer: siteKey}
	// A workstation with only the pinned public root can verify this delegation.
	if err := pki.ValidateIssuerChain(siteIssuer.Chain, time.Now()); err != nil {
		return err
	}
	key, err := pki.GenerateKey("ed25519")
	if err != nil {
		return err
	}
	// The issuer approves the known public key independently of the submitted CSR.
	enrollment, err := demo.GrantProfile(key.Public(), netip.MustParseAddr("10.13.0.1"), netip.MustParseAddr("fd13::1"), nil)
	if err != nil {
		return err
	}
	enrollment.Groups = []string{"Clients"}
	csr, err := pki.CreateCSR(key, pkix.Name{CommonName: "alice"})
	if err != nil {
		return err
	}
	identityKey, err := pki.GenerateKey("ed25519")
	if err != nil {
		return err
	}
	encoded, err := pki.EncodeKeyPEM(identityKey, "example passphrase")
	if err != nil {
		return err
	}
	defer clear(encoded)
	identityKey, err = pki.ParseKeyPEM(encoded, "example passphrase")
	if err != nil {
		return err
	}
	identityCSR, err := pki.CreateCSR(identityKey, pkix.Name{CommonName: "Demo identity CA"})
	if err != nil {
		return err
	}
	root := authority.Chain[0]
	authority.CRLURLs = []string{"https://pki.example/root.crl"}
	intermediate, err := authority.IssueCA(identityCSR, pki.CAProfile{Subject: identityCSR.Subject, NotBefore: root.NotBefore, NotAfter: root.NotAfter}, sha256.Sum256(identityCSR.RawSubjectPublicKeyInfo))
	if err != nil {
		return err
	}
	identityCA := pki.Issuer{Chain: pki.IssuedChain(intermediate, authority.Chain), Signer: identityKey, OCSPURLs: []string{"http://ocsp.example/identity"}, CRLURLs: []string{"https://pki.example/identity.crl"}}
	fmt.Printf("Identity CA EKU=%v, pathLen=%d\n", intermediate.ExtKeyUsage, intermediate.MaxPathLen)
	node, err := identityCA.IssueNode(csr, enrollment.PublicKeyHash, enrollment.NotBefore, enrollment.NotAfter)
	if err != nil {
		return err
	}
	nodes := pki.IssuedChain(node, identityCA.Chain)
	id, _, err := pki.VerifyNode(nodes, root, x509.ExtKeyUsageServerAuth, time.Now())
	if err != nil {
		return err
	}
	enrollment.Name = "alice"
	leaf, err := siteIssuer.IssueGrant(csr, enrollment)
	if err != nil {
		return fmt.Errorf("issue leaf: %w", err)
	}

	roots := x509.NewCertPool()
	roots.AddCert(authority.Chain[0])
	grants := pki.IssuedChain(leaf, siteIssuer.Chain)
	if err := cluster.CheckPinnedCA(nodes, grants); err != nil {
		return err
	}
	_, err = pki.VerifyGrant(grants, roots, cluster, id, time.Now())
	if err != nil {
		return fmt.Errorf("verify cluster grant: %w", err)
	}
	member := pki.Identity{ID: id, Addresses: pki.Addresses{IPv4: enrollment.IPv4, IPv6: enrollment.IPv6}, Scope: enrollment.Scope}
	deployment := service.Profile{
		Config: template, Root: pki.EncodeCertificatesPEM(authority.Chain),
		Node: pki.EncodeCertificatesPEM(nodes), Grant: pki.EncodeCertificatesPEM(grants),
	}
	if _, err = service.InspectTemplate(&deployment, cluster, member); err != nil {
		return fmt.Errorf("validate deployment: %w", err)
	}
	fmt.Printf("site CA public key: %s, signed by cluster with %s\n", site.PublicKeyAlgorithm, site.SignatureAlgorithm)
	fmt.Printf("verified %s on demo with a %s cluster grant\n", id, leaf.SignatureAlgorithm)
	fmt.Printf("node OCSP=%v CRL=%v\n", node.OCSPServer, node.CRLDistributionPoints)
	return nil
}
