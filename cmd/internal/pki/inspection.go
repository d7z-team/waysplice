package pki

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/cmd/internal/command"
	"gopkg.d7z.net/waysplice/internal/keyfile"
	"gopkg.d7z.net/waysplice/internal/limits"
	"gopkg.d7z.net/waysplice/pki"

	"github.com/spf13/cobra"
)

func newInspectCommand() *cobra.Command {
	cmd := command.New("inspect", "Inspect a certificate, CSR or key")
	var src, dst, fingerprint, format string
	cmd.Flags().StringVar(&src, "in", "-", "input file or stdin")
	command.Files(cmd, "in")
	command.Output(cmd, &dst, true)
	command.Enum(cmd, &fingerprint, "fingerprint", "", "digest only", "spki", "certificate")
	command.Enum(cmd, &format, "format", "text", "output format", "text", "json")
	cmd.RunE = func(cmd *cobra.Command, _ []string) error {
		input, err := readInput(src, cmd.InOrStdin())
		if err != nil {
			return err
		}
		defer clear(input)
		data, err := inspect(input, fingerprint, format)
		if err != nil {
			return err
		}
		return command.WriteOutput(dst, data, cmd.OutOrStdout())
	}
	return cmd
}

func newVerifyCommand() *cobra.Command {
	cmd := command.New("verify", "Verify a credential offline")
	flags := cmd.Flags()
	var src, dst, role, rootFile, pin string
	var peer pki.PeerID
	flags.StringVar(&src, "in", "-", "input file or stdin")
	command.Output(cmd, &dst, true)
	command.Enum(cmd, &role, "role", "node", "credential role", "node", "grant")
	flags.StringVar(&rootFile, "root", "", "ordinary trusted root")
	flags.StringVar(&pin, "cluster-ca", "", "pinned cluster CA")
	flags.TextVar(&peer, "peer", pki.PeerID{}, "optional expected public key")
	flags.Lookup("peer").DefValue = ""
	command.Required(cmd, "root")
	command.Files(cmd, "in", "root", "cluster-ca")
	cmd.RunE = func(cmd *cobra.Command, _ []string) error {
		if role == "grant" && pin == "" {
			return errors.New("grant verification requires --cluster-ca")
		}
		inputData, err := readInput(src, cmd.InOrStdin())
		if err != nil {
			return err
		}
		now := time.Now().UTC().Truncate(time.Second)
		roots, err := readChain(rootFile)
		if err != nil {
			return err
		}
		if len(roots) != 1 {
			return errors.New("one ordinary root required")
		}
		chain, err := pki.ParseCertificatesPEM(inputData)
		if err != nil {
			return err
		}
		if !flags.Changed("peer") {
			peer, err = pki.NewPeerID(chain[0].PublicKey)
			if err != nil {
				return err
			}
		}
		switch role {
		case "node":
			if err = waysplice.CheckCredentialSize(chain, nil); err != nil {
				return err
			}
			for _, usage := range []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth} {
				id, _, err := pki.VerifyNode(chain, roots[0], usage, now)
				if err != nil {
					return err
				}
				if id != peer {
					return errors.New("unexpected node key")
				}
			}
		case "grant":
			if err = waysplice.CheckCredentialSize(nil, chain); err != nil {
				return err
			}
			clusterChain, err := readChain(pin)
			if err != nil {
				return err
			}
			if clusterChain[0].CheckSignatureFrom(roots[0]) != nil {
				return errors.New("root-issued cluster CA required")
			}
			cluster, err := pki.ReadClusterCA(clusterChain[0])
			if err != nil {
				return err
			}
			if err := cluster.CheckPinnedCA(nil, chain); err != nil {
				return err
			}
			pool := x509.NewCertPool()
			pool.AddCert(roots[0])
			if _, err = pki.VerifyGrant(chain, pool, cluster, peer, now); err != nil {
				return err
			}
		}
		data := fmt.Appendf(nil, "%s peer=%s role=%s\n", chain[0].Subject, peer, role)
		return command.WriteOutput(dst, data, cmd.OutOrStdout())
	}
	return cmd
}

func inspect(input []byte, fingerprint, format string) ([]byte, error) {
	var cert *x509.Certificate
	trimmed := bytes.TrimSpace(input)
	if bytes.HasPrefix(trimmed, []byte("-----BEGIN CERTIFICATE-----")) {
		chain, err := pki.ParseCertificatesPEM(trimmed)
		if err != nil {
			return nil, err
		}
		cert = chain[0]
	} else {
		cert, _ = x509.ParseCertificate(input)
	}
	var spki, certificate []byte
	var detail string
	var topologyRead bool
	var crlURLs, ocspURLs, groups, permitted []string
	if cert != nil {
		spki = cert.RawSubjectPublicKeyInfo
		certificate = cert.Raw
		crlURLs, ocspURLs = cert.CRLDistributionPoints, cert.OCSPServer
		detail = fmt.Sprintf("certificate subject=%s issuer=%s serial=%s expires=%s publicKey=%s signature=%s", cert.Subject, cert.Issuer, cert.SerialNumber, cert.NotAfter, cert.PublicKeyAlgorithm, cert.SignatureAlgorithm)
		detail += fmt.Sprintf(" extendedKeyUsage=%v unknownExtendedKeyUsage=%v", cert.ExtKeyUsage, cert.UnknownExtKeyUsage)
		if len(cert.CRLDistributionPoints) > 0 {
			detail += fmt.Sprintf(" crlDistributionPoints=%v", cert.CRLDistributionPoints)
		}
		if len(cert.OCSPServer) > 0 {
			detail += fmt.Sprintf(" ocsp=%v", cert.OCSPServer)
		}
		if cert.IsCA {
			detail += fmt.Sprintf(" pathLen=%d", cert.MaxPathLen)
			scope, present, err := pki.CertificateScope(cert)
			if err != nil {
				return nil, err
			}
			if present {
				permitted = scope.Groups
				detail += fmt.Sprintf(" network=%s cluster=%t routes=%v anycastPools=%v", scope.Network, scope.Cluster, scope.RoutedPrefixes, scope.AnycastPools)
			}
			if scope.Cluster {
				plan, err := pki.ReadClusterCA(cert)
				if err != nil {
					return nil, err
				}
				v4, v6 := plan.MemberPrefixes()
				detail += fmt.Sprintf(" memberIPv4=%s memberIPv6=%s", v4, v6)
			} else {
				detail += fmt.Sprintf(" permittedIPs=%v", cert.PermittedIPRanges)
			}
		} else if len(cert.IPAddresses) > 0 {
			identity, err := pki.ReadIdentity(cert)
			if err != nil {
				return nil, err
			}
			groups = identity.Groups
			topologyRead = identity.TopologyRead
			detail += fmt.Sprintf(" network=%s peer=%s ipv4=%s ipv6=%s routes=%v anycastIPs=%v", identity.Network, identity.ID, identity.IPv4, identity.IPv6, identity.RoutedPrefixes, identity.AnycastIPs)
		}
	} else if csr, err := pki.ParseCSR(input); err == nil {
		spki = csr.RawSubjectPublicKeyInfo
		detail = "CSR " + csr.Subject.String()
	} else if errors.Is(err, pki.ErrCSRSignature) || bytes.HasPrefix(trimmed, []byte("-----BEGIN CERTIFICATE REQUEST-----")) {
		return nil, err
	} else {
		spki, detail, err = inspectKey(input)
		if err != nil {
			return nil, err
		}
	}
	spkiHash := fmt.Sprintf("%x", sha256.Sum256(spki))
	certHash := ""
	if len(certificate) > 0 {
		certHash = fmt.Sprintf("%x", sha256.Sum256(certificate))
	}
	switch fingerprint {
	case "spki":
		return []byte(spkiHash + "\n"), nil
	case "certificate":
		if certHash == "" {
			return nil, errors.New("certificate input required")
		}
		return []byte(certHash + "\n"), nil
	}
	if len(groups) != 0 {
		detail += " groups=" + strings.Join(groups, ",")
	}
	if len(permitted) != 0 {
		detail += " permittedGroups=" + strings.Join(permitted, ",")
	}
	if topologyRead {
		detail += " topologyRead=true"
	}
	if format == "json" {
		return json.Marshal(struct {
			TopologyRead bool     `json:"topology_read,omitempty"`
			Groups       []string `json:"groups,omitempty"`
			Permitted    []string `json:"permitted_groups,omitempty"`
			Details      string   `json:"details"`
			SPKI         string   `json:"spki_sha256"`
			Certificate  string   `json:"certificate_sha256,omitempty"`
			CRL          []string `json:"crl_distribution_points,omitempty"`
			OCSP         []string `json:"ocsp_servers,omitempty"`
		}{TopologyRead: topologyRead, Groups: groups, Permitted: permitted, Details: detail, SPKI: spkiHash, Certificate: certHash, CRL: crlURLs, OCSP: ocspURLs})
	}
	return fmt.Appendf(nil, "%s SPKI-SHA256=%s certificate-SHA256=%s\n", detail, spkiHash, certHash), nil
}

func inspectKey(input []byte) ([]byte, string, error) {
	trimmed := bytes.TrimSpace(input)
	var signer crypto.Signer
	var err error
	switch {
	case bytes.HasPrefix(trimmed, []byte("-----BEGIN PUBLIC KEY-----")):
		der, err := keyfile.Decode(trimmed, "PUBLIC KEY")
		if err != nil {
			return nil, "", err
		}
		_, err = x509.ParsePKIXPublicKey(der)
		return der, "public key", err
	case bytes.HasPrefix(trimmed, []byte("-----BEGIN")):
		signer, err = pki.ParseKeyPEM(input, "")
	default:
		if _, err := x509.ParsePKIXPublicKey(input); err == nil {
			return input, "public key", nil
		}
		signer, err = keyfile.ParseDER(input)
		if _, oversize := errors.AsType[*limits.Error](err); err != nil && !oversize {
			return nil, "", errors.New("unrecognized certificate, CSR, or key")
		}
	}
	if err != nil {
		return nil, "", err
	}
	spki, err := x509.MarshalPKIXPublicKey(signer.Public())
	return spki, "private key", err
}
