package issuer

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"io"
	"time"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/client/internal/i18n"
	"gopkg.d7z.net/waysplice/internal/limits"
	"gopkg.d7z.net/waysplice/pki"
	"gopkg.d7z.net/waysplice/service"

	"go.yaml.in/yaml/v3"
)

type Inspection struct {
	CSR                   *x509.CertificateRequest
	CA, Node, Grant, Root []*x509.Certificate
	Config                []byte
}

func (item Inspection) Profile() service.Profile {
	return service.Profile{
		Config: item.Config, Root: pki.EncodeCertificatesPEM(item.Root),
		Node: pki.EncodeCertificatesPEM(item.Node), Grant: pki.EncodeCertificatesPEM(item.Grant),
	}
}

func ParseCSR(data []byte) (*x509.CertificateRequest, error) {
	csr, err := pki.ParseCSR(data)
	if err == nil {
		return csr, nil
	}
	if errors.Is(err, pki.ErrCSRSignature) {
		return nil, i18n.Problem{Code: "error.signature"}
	}
	if _, ok := errors.AsType[*limits.Error](err); ok {
		return nil, err
	}
	return nil, i18n.Problem{Code: "ca.invalidCSR"}
}

func Inspect(r io.Reader) (Inspection, error) {
	data, err := limits.CertificateFile.Read(r)
	if err != nil {
		return Inspection{}, err
	}
	trimmed := bytes.TrimSpace(data)
	unknown := i18n.Problem{Code: "ca.unknownInput"}
	switch {
	case len(trimmed) == 0:
		return Inspection{}, i18n.Problem{Code: "ca.emptyFile"}
	case bytes.HasPrefix(trimmed, []byte("-----BEGIN CERTIFICATE REQUEST-----")):
		csr, err := ParseCSR(trimmed)
		return Inspection{CSR: csr}, err
	case bytes.HasPrefix(trimmed, []byte("-----BEGIN CERTIFICATE-----")):
		return inspectChain(trimmed)
	case data[0] == 0x30:
		// DER certificates and requests both begin with an ASN.1 SEQUENCE.
		if item, err := inspectChain(data); err == nil {
			return item, nil
		}
		csr, err := ParseCSR(data)
		if errors.Is(err, i18n.Problem{Code: "ca.invalidCSR"}) {
			return Inspection{}, unknown
		}
		return Inspection{CSR: csr}, err
	case bytes.HasPrefix(trimmed, []byte("-----BEGIN")):
		header, _, _ := bytes.Cut(trimmed, []byte("\n"))
		if bytes.Contains(header, []byte("PRIVATE KEY-----")) {
			return Inspection{}, i18n.Problem{Code: "ca.privateKey"}
		}
		return Inspection{}, unknown
	}

	var item Inspection
	deployment, err := service.ReadProfile(bytes.NewReader(data))
	if err != nil {
		if _, ok := errors.AsType[*limits.Error](err); ok {
			return item, err
		}
		// A scalar on the clipboard may be valid YAML but is not a deployment.
		var fields struct{ PKI yaml.Node }
		if yaml.Unmarshal(data, &fields) == nil && fields.PKI.Kind != 0 {
			return item, i18n.Problem{Code: "ca.invalidConfig"}
		}
		return item, unknown
	}
	clear(deployment.Key)
	if len(deployment.Node)+len(deployment.Grant) == 0 {
		return item, i18n.Problem{Code: "ca.noCertificates"}
	}
	item.Config = deployment.Config
	for _, file := range []struct {
		field string
		data  []byte
		chain *[]*x509.Certificate
	}{
		{"pki.root_ca", deployment.Root, &item.Root},
		{"pki.cert", deployment.Node, &item.Node},
		{"pki.grant", deployment.Grant, &item.Grant},
	} {
		if len(file.data) == 0 {
			continue
		}
		*file.chain, err = pki.ParseCertificatesPEM(file.data)
		if err != nil {
			return Inspection{}, i18n.Problem{Code: "ca.invalidConfigCert", Value: file.field}
		}
	}
	if len(item.Root) > 1 {
		return Inspection{}, i18n.Problem{Code: "ca.invalidConfigCert", Value: "pki.root_ca"}
	}
	return item, nil
}

type CertificatePart int

const (
	RootCertificate CertificatePart = iota
	NodeCertificate
	GrantCertificate
)

type Delivery struct {
	Part    CertificatePart
	PEM     []byte
	Issuer  string
	Expires time.Time
}

func ReadDelivery(r io.Reader) (Delivery, error) {
	data, err := limits.CertificateFile.Read(r)
	if err != nil {
		return Delivery{}, err
	}
	item, err := inspectChain(data)
	if err != nil {
		return Delivery{}, err
	}
	part, chain := NodeCertificate, item.Node
	switch {
	case len(item.CA) > 0:
		if len(item.CA) != 1 || pki.ValidateRoot(item.CA[0]) != nil {
			return Delivery{}, i18n.Problem{Code: "ca.invalidRoot"}
		}
		part, chain = RootCertificate, item.CA
	case len(item.Grant) > 0:
		if _, err := pki.ReadClusterCA(item.Grant[len(item.Grant)-1]); err != nil {
			return Delivery{}, i18n.Problem{Code: "ca.incompleteGrant"}
		}
		part, chain = GrantCertificate, item.Grant
	}
	return Delivery{Part: part, PEM: pki.EncodeCertificatesPEM(chain), Issuer: chain[0].Issuer.CommonName, Expires: chain[0].NotAfter}, nil
}

func inspectChain(data []byte) (Inspection, error) {
	var chain []*x509.Certificate
	var err error
	if len(data) > 0 && data[0] == 0x30 {
		chain, err = x509.ParseCertificates(data)
	} else {
		chain, err = pki.ParseCertificatesPEM(bytes.TrimSpace(data))
	}
	if err != nil || len(chain) == 0 {
		return Inspection{}, i18n.Problem{Code: "ca.invalidCert"}
	}
	switch {
	case chain[0].IsCA:
		return Inspection{CA: chain}, nil
	case len(chain[0].IPAddresses) > 0:
		return Inspection{Grant: chain}, nil
	default:
		return Inspection{Node: chain}, nil
	}
}

// Verify uses a separately selected local anchor, even when the file includes a root.
func (item Inspection) Verify(anchor Authority, now time.Time) error {
	if len(item.Grant) > 0 {
		if anchor.Role != Cluster {
			return errors.New("select a cluster")
		}
	} else if anchor.Role != Root {
		return errors.New("select a root")
	}
	root := anchor.Chain[len(anchor.Chain)-1]
	if len(item.Root) > 0 && !item.Root[0].Equal(root) {
		return errors.New("root fingerprint mismatch")
	}
	if len(item.CA) > 0 {
		chain := item.CA
		if !chain[len(chain)-1].Equal(root) {
			chain = append(chain, root)
		}
		return pki.ValidateIssuerChain(chain, now)
	}
	if err := waysplice.CheckCredentialSize(item.Node, item.Grant); err != nil {
		return err
	}
	var peer pki.PeerID
	if len(item.Node) > 0 {
		var err error
		peer, _, err = pki.VerifyNode(item.Node, root, x509.ExtKeyUsageClientAuth, now)
		if err != nil {
			return err
		}
	}
	if len(item.Grant) == 0 {
		return nil
	}
	if len(item.Node) == 0 {
		peer = sha256.Sum256(item.Grant[0].RawSubjectPublicKeyInfo)
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	cluster := anchor.Plan()
	if err := cluster.CheckPinnedCA(item.Node, item.Grant); err != nil {
		return err
	}
	if _, err := pki.VerifyGrant(item.Grant, roots, cluster, peer, now); err != nil {
		return err
	}
	if len(item.Config) == 0 && len(item.Node) == 0 {
		return nil
	}
	member, err := pki.ReadIdentity(item.Grant[0])
	if err != nil {
		return err
	}
	p := service.Profile{Config: item.Config}
	if len(item.Node) > 0 {
		p = item.Profile()
	}
	if len(p.Config) == 0 {
		p.Config = []byte("{}")
	}
	_, err = service.InspectTemplate(&p, cluster, member)
	return err
}
