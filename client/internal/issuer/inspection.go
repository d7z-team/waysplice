package issuer

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"time"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/internal/limits"
	"gopkg.d7z.net/waysplice/pki"
	"gopkg.d7z.net/waysplice/service"
)

type Inspection struct {
	CSR                   *x509.CertificateRequest
	CA, Node, Grant, Root []*x509.Certificate
	Config                []byte
}

func (item Inspection) Profile(replacement bool) service.Profile {
	p := service.Profile{Node: pki.EncodeCertificatesPEM(item.Node), Grant: pki.EncodeCertificatesPEM(item.Grant)}
	if !replacement {
		p.Config, p.Root = item.Config, pki.EncodeCertificatesPEM(item.Root)
	}
	return p
}

func Inspect(data []byte) (Inspection, error) {
	if err := limits.CertificateFile.Check(len(data)); err != nil {
		return Inspection{}, err
	}
	var item Inspection
	trimmed := bytes.TrimSpace(data)
	if !bytes.HasPrefix(trimmed, []byte("-----BEGIN")) && (len(data) == 0 || data[0] != 0x30) {
		deployment, err := service.ReadProfile(bytes.NewReader(data))
		if err != nil {
			return item, err
		}
		clear(deployment.Key)
		item.Config = deployment.Config
		for _, file := range []struct {
			data  []byte
			chain *[]*x509.Certificate
		}{{deployment.Root, &item.Root}, {deployment.Node, &item.Node}, {deployment.Grant, &item.Grant}} {
			if len(file.data) == 0 {
				continue
			}
			*file.chain, err = pki.ParseCertificatesPEM(file.data)
			if err != nil {
				return item, err
			}
		}
		if len(item.Root) > 1 || len(item.Node)+len(item.Grant) == 0 {
			return item, errors.New("invalid certificate bundle")
		}
		return item, nil
	}
	if csr, err := pki.ParseCSR(data); err == nil {
		item.CSR = csr
		return item, nil
	} else if bytes.Contains(data, []byte("BEGIN CERTIFICATE REQUEST")) {
		return item, err
	}
	var chain []*x509.Certificate
	var err error
	if bytes.HasPrefix(trimmed, []byte("-----BEGIN")) {
		chain, err = pki.ParseCertificatesPEM(data)
	} else {
		chain, err = x509.ParseCertificates(data)
	}
	if err != nil {
		return item, err
	}
	if len(chain) == 0 {
		return item, errors.New("empty certificate chain")
	}
	switch {
	case chain[0].IsCA:
		item.CA = chain
	case len(chain[0].IPAddresses) > 0:
		item.Grant = chain
	default:
		item.Node = chain
	}
	return item, nil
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
		p = item.Profile(false)
	}
	if len(p.Config) == 0 {
		p.Config = []byte("{}")
	}
	_, err = service.InspectTemplate(&p, cluster, member)
	return err
}
