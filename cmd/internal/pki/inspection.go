package pki

import (
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"time"

	"gopkg.d7z.net/waysplice/pki"
	"gopkg.d7z.net/waysplice/pki/renewal"
)

func runInspection(args []string, in io.Reader, out, diagnostics io.Writer) error {
	op := args[0]
	fs := flag.NewFlagSet("waysplice pki "+op, flag.ContinueOnError)
	fs.SetOutput(diagnostics)
	setUsage(fs, op)
	var src, dst, fingerprint, format, role, rootFile, pin string
	var peer pki.PeerID
	fs.StringVar(&src, "in", "-", "input file or stdin")
	fs.StringVar(&dst, "out", "-", "new output file or stdout")
	switch op {
	case "inspect":
		fs.StringVar(&fingerprint, "fingerprint", "", "spki or certificate digest only")
		fs.StringVar(&format, "format", "text", "text or json")
	case "export":
		fs.StringVar(&format, "format", "pem", "pem or der")
	case "verify":
		fs.StringVar(&role, "role", "node", "node or grant")
		fs.StringVar(&rootFile, "root", "", "ordinary trusted root")
		fs.StringVar(&pin, "cluster-ca", "", "pinned cluster CA")
		fs.TextVar(&peer, "peer", pki.PeerID{}, "optional expected public key")
	}
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	peerProvided := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "peer" {
			peerProvided = true
		}
	})
	b, err := input(src, in)
	if err != nil {
		return err
	}
	now := time.Now().UTC().Truncate(time.Second)
	var data []byte
	switch op {
	case "verify":
		cs, e := readChain(rootFile)
		if e != nil {
			return e
		}
		if len(cs) != 1 {
			return errors.New("one ordinary root required")
		}
		chain, e := pki.ParseCertificatesPEM(b)
		if e != nil {
			return e
		}
		if !peerProvided {
			peer, e = pki.NewPeerID(chain[0].PublicKey)
			if e != nil {
				return e
			}
		}
		switch role {
		case "node":
			for _, u := range []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth} {
				id, _, err := pki.VerifyNode(chain, cs[0], u, now)
				if err != nil {
					return err
				}
				if id != peer {
					return errors.New("unexpected node key")
				}
			}
		case "grant":
			pins, err := readChain(pin)
			if err != nil {
				return err
			}
			if pins[0].CheckSignatureFrom(cs[0]) != nil {
				return errors.New("root-issued cluster CA required")
			}
			cluster, err := pki.ReadClusterCA(pins[0])
			if err != nil {
				return err
			}
			pool := x509.NewCertPool()
			pool.AddCert(cs[0])
			if _, err = pki.VerifyGrant(chain, pool, cluster, peer, now); err != nil {
				return err
			}
		default:
			return errors.New("unknown verification role")
		}
		data = fmt.Appendf(nil, "%s peer=%s role=%s\n", chain[0].Subject, peer, role)
	case "inspect":
		data, err = inspect(b, fingerprint, format)
	case "export":
		if block, _ := pem.Decode(b); block != nil {
			b = block.Bytes
		}
		c, e := x509.ParseCertificate(b)
		if e != nil {
			return e
		}
		switch format {
		case "pem":
			data = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
		case "der":
			data = c.Raw
		default:
			return errors.New("format must be pem or der")
		}
	}
	if err != nil {
		return err
	}
	return save(dst, data, out)
}

func inspect(b []byte, fingerprint, format string) ([]byte, error) {
	block, _ := pem.Decode(b)
	if block != nil {
		b = block.Bytes
	}
	var spki, certificate []byte
	var detail string
	if c, e := x509.ParseCertificate(b); e == nil {
		spki = c.RawSubjectPublicKeyInfo
		certificate = c.Raw
		detail = fmt.Sprintf("certificate subject=%s issuer=%s serial=%s expires=%s publicKey=%s signature=%s", c.Subject, c.Issuer, c.SerialNumber, c.NotAfter, c.PublicKeyAlgorithm, c.SignatureAlgorithm)
		detail += fmt.Sprintf(" extendedKeyUsage=%v unknownExtendedKeyUsage=%v", c.ExtKeyUsage, c.UnknownExtKeyUsage)
		if len(c.CRLDistributionPoints) > 0 {
			detail += fmt.Sprintf(" crlDistributionPoints=%v", c.CRLDistributionPoints)
		}
		if c.IsCA {
			detail += fmt.Sprintf(" pathLen=%d", c.MaxPathLen)
			scope, present, err := pki.CertificateScope(c)
			if err != nil {
				return nil, err
			}
			if present {
				detail += fmt.Sprintf(" network=%s cluster=%t routes=%v anycastPools=%v", scope.Network, scope.Cluster, scope.RoutedPrefixes, scope.AnycastPools)
			}
			if scope.Cluster {
				plan, err := pki.ReadClusterCA(c)
				if err != nil {
					return nil, err
				}
				v4, v6 := plan.MemberPrefixes()
				detail += fmt.Sprintf(" memberIPv4=%s memberIPv6=%s", v4, v6)
			} else {
				detail += fmt.Sprintf(" permittedIPs=%v", c.PermittedIPRanges)
			}
		} else if len(c.IPAddresses) > 0 {
			identity, err := pki.ReadIdentity(c)
			if err != nil {
				return nil, err
			}
			detail += fmt.Sprintf(" network=%s peer=%s ipv4=%s ipv6=%s routes=%v anycastIPs=%v", identity.Network, identity.ID, identity.IPv4, identity.IPv6, identity.RoutedPrefixes, identity.AnycastIPs)
		}
	} else if r, e := x509.ParseCertificateRequest(b); e == nil {
		spki = r.RawSubjectPublicKeyInfo
		detail = "CSR " + r.Subject.String()
	} else if k, e := x509.ParsePKCS8PrivateKey(b); e == nil {
		signer, ok := k.(crypto.Signer)
		if !ok {
			return nil, errors.New("unsupported key")
		}
		spki, e = x509.MarshalPKIXPublicKey(signer.Public())
		if e != nil {
			return nil, e
		}
		detail = "private key"
	} else if _, e := x509.ParsePKIXPublicKey(b); e == nil {
		spki = b
		detail = "public key"
	} else {
		return nil, errors.New("unrecognized certificate, CSR, or key")
	}
	spkiHash := fmt.Sprintf("%x", sha256.Sum256(spki))
	certHash := ""
	if len(certificate) > 0 {
		certHash = renewal.Fingerprint(certificate)
	}
	switch fingerprint {
	case "spki":
		return []byte(spkiHash + "\n"), nil
	case "certificate":
		if certHash == "" {
			return nil, errors.New("certificate input required")
		}
		return []byte(certHash + "\n"), nil
	case "":
	default:
		return nil, errors.New("fingerprint must be spki or certificate")
	}
	if format == "json" {
		return json.Marshal(struct {
			Details     string `json:"details"`
			SPKI        string `json:"spki_sha256"`
			Certificate string `json:"certificate_sha256,omitempty"`
		}{detail, spkiHash, certHash})
	}
	if format != "text" {
		return nil, errors.New("format must be text or json")
	}
	return fmt.Appendf(nil, "%s SPKI-SHA256=%s certificate-SHA256=%s\n", detail, spkiHash, certHash), nil
}
