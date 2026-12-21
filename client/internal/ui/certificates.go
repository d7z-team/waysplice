package ui

import (
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"fmt"
	"strings"
	"time"

	"gopkg.d7z.net/waysplice/client/internal/issuer"
	"gopkg.d7z.net/waysplice/pki"

	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/widget"
)

func certificateAlgorithms(publicKey any, algorithm x509.PublicKeyAlgorithm, signature x509.SignatureAlgorithm) string {
	label := algorithm.String()
	switch key := publicKey.(type) {
	case *rsa.PublicKey:
		label = fmt.Sprintf("RSA-%d", key.N.BitLen())
	case *mldsa.PublicKey:
		label = key.Parameters().String()
	}
	if label == signature.String() {
		return label
	}
	return label + " · " + signature.String()
}

func (s *signing) inspect(item issuer.Inspection) {
	if csr := item.CSR; csr != nil {
		body := container.NewVBox(heading(s.T("ca.csrVerified")))
		if subject := csr.Subject.String(); subject != "" {
			body.Add(bodyText(subject))
		}
		body.Add(bodyText(certificateAlgorithms(csr.PublicKey, csr.PublicKeyAlgorithm, csr.SignatureAlgorithm)))
		body.Add(s.fingerprint("SPKI", fmt.Sprintf("%x", sha256.Sum256(csr.RawSubjectPublicKeyInfo))))
		s.openPage("CSR", body, false)
		return
	}
	result := bodyText(s.T("ca.parsed"))
	body := container.NewVBox(result, bodyText(s.T("ca.offline")))
	var choices []issuer.Authority
	var names []string
	for _, a := range authorities(s.Vault) {
		if len(item.Grant) > 0 && a.Role == issuer.Cluster || len(item.Grant) == 0 && a.Role == issuer.Root {
			choices = append(choices, a)
			names = append(names, a.Name+" · "+a.ID()[:8])
		}
	}
	if len(choices) > 0 {
		trust := widget.NewSelect(names, nil)
		trust.PlaceHolder = s.T("ca.verify")
		trust.OnChanged = func(string) {
			if err := item.Verify(choices[trust.SelectedIndex()], time.Now()); err != nil {
				result.Importance = widget.DangerImportance
				result.SetText(s.Explain(err))
			} else {
				result.Importance = widget.SuccessImportance
				result.SetText(s.T("ca.trusted"))
			}
		}
		body.Add(trust)
	}
	for _, part := range []struct {
		key   string
		chain []*x509.Certificate
	}{
		{"ca.nodeCert", item.Node}, {"ca.grantCert", item.Grant}, {"ca.root", item.CA}, {"identity.root", item.Root},
	} {
		for _, cert := range part.chain {
			title := s.T(part.key)
			scope, scoped, err := pki.CertificateScope(cert)
			if cert.IsCA {
				switch {
				case cert.Equal(part.chain[len(part.chain)-1]) && pki.ValidateRoot(cert) == nil:
					title = s.T("ca.root")
				case len(cert.PermittedIPRanges) > 0:
					title = s.T("ca.site")
					if scoped && scope.Cluster {
						title = s.T("ca.cluster")
					}
				default:
					title = s.T("ca.identity")
				}
			}
			lines := container.NewVBox(heading(title), bodyText(cert.Subject.String()), bodyText(cert.NotBefore.Local().Format(time.DateTime)+" – "+cert.NotAfter.Local().Format(time.DateTime)))
			if cert.IsCA && len(cert.PermittedIPRanges) > 0 {
				lines.Add(kvRow(s.T("ca.prefixes"), monoText(addressLines(cert.PermittedIPRanges))))
			}
			if !cert.IsCA && len(cert.IPAddresses) > 0 {
				lines.Add(monoText(addressLines(cert.IPAddresses)))
			}
			if err != nil {
				lines.Add(bodyText(s.Explain(err)))
			} else if scoped {
				lines.Add(kvRow(s.T("network.title"), bodyText(scope.Network)))
				routeLabel := "identity.prefixes"
				if scope.Cluster {
					routeLabel = "ca.routeScope"
				} else if cert.IsCA {
					routeLabel = "ca.delegation"
				}
				for _, pair := range [][2]string{
					{s.T("identity.groups"), strings.Join(scope.Groups, ", ")},
					{s.T(routeLabel), addressLines(scope.RoutedPrefixes)},
					{s.T("identity.allowedVIP"), addressLines(scope.AnycastIPs)},
					{s.T("ca.pools"), addressLines(scope.AnycastPools)},
				} {
					if pair[1] != "" {
						lines.Add(kvRow(pair[0], bodyText(pair[1])))
					}
				}
			}
			description := certificateAlgorithms(cert.PublicKey, cert.PublicKeyAlgorithm, cert.SignatureAlgorithm)
			details := container.NewVBox(bodyText(cert.Issuer.String()), bodyText(description), kvRow(s.T("ca.serial"), monoText(cert.SerialNumber.Text(16))),
				s.fingerprint("SPKI", fmt.Sprintf("%x", sha256.Sum256(cert.RawSubjectPublicKeyInfo))), s.fingerprint("X.509", issuer.Fingerprint(cert)))
			if len(cert.CRLDistributionPoints) > 0 {
				details.Add(kvRow("CRL", bodyText(strings.Join(cert.CRLDistributionPoints, "\n"))))
			}
			if len(cert.OCSPServer) > 0 {
				details.Add(kvRow("OCSP", bodyText(strings.Join(cert.OCSPServer, "\n"))))
			}
			lines.Add(widget.NewAccordion(widget.NewAccordionItem(s.T("action.details"), details)))
			body.Add(card(panel, lines))
		}
	}
	s.openPage(s.T("ca.inspect"), body, false)
}
