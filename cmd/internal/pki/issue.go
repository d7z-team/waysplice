package pki

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"gopkg.d7z.net/waysplice/cmd/internal/command"
	"gopkg.d7z.net/waysplice/pki"

	"github.com/spf13/cobra"
)

var signatureAlgorithms = []x509.SignatureAlgorithm{
	x509.SHA256WithRSA, x509.SHA384WithRSA, x509.SHA512WithRSA,
	x509.SHA256WithRSAPSS, x509.SHA384WithRSAPSS, x509.SHA512WithRSAPSS,
	x509.ECDSAWithSHA256, x509.ECDSAWithSHA384, x509.ECDSAWithSHA512,
	x509.PureEd25519, x509.MLDSA44, x509.MLDSA65, x509.MLDSA87,
}

type issueOptions struct {
	role, keyFile, caFile, src, dst      string
	name, signature, network, groups     string
	days, depth                          int
	cluster                              bool
	password                             passwordInput
	approved                             pki.PeerID
	v4, v6                               netip.Addr
	routes, anycastIPs, pools, permitted []string
	crlURLs, ocspURLs                    []string
}

func newIssueCommand(role, short string) *cobra.Command {
	cmd := command.New(role, short)
	flags := cmd.Flags()
	o := issueOptions{role: role}
	o.password.bind(cmd)
	flags.IntVar(&o.days, "days", 30, "validity in days")
	command.Output(cmd, &o.dst, true)
	if role == "root" {
		flags.StringVar(&o.keyFile, "key", "", "local PKCS#8 private key")
		flags.StringVar(&o.name, "name", "", "subject common name")
		command.Required(cmd, "key", "name")
		command.Files(cmd, "key")
	} else {
		flags.StringVar(&o.caFile, "ca", "", "issuing CA PEM chain")
		flags.StringVar(&o.keyFile, "ca-key", "", "issuing CA key")
		flags.StringVar(&o.src, "in", "-", "input path or stdin")
		flags.StringArrayVar(&o.crlURLs, "crl-url", nil, "full CRL URL (repeatable)")
		flags.StringArrayVar(&o.ocspURLs, "ocsp-url", nil, "OCSP responder URL (repeatable)")
		flags.TextVar(&o.approved, "approved-key", pki.PeerID{}, "independently approved SHA-256 SPKI")
		flags.Lookup("approved-key").DefValue = ""
		command.Required(cmd, "ca", "ca-key", "approved-key")
		command.Files(cmd, "ca", "ca-key", "in")
		if role != "node" {
			flags.StringVar(&o.name, "name", "", "approved subject common name")
			flags.StringSliceVar(&o.routes, "routes", nil, "approved routed prefixes; comma-separated or repeated")
		}
	}
	switch role {
	case "grant":
		flags.StringVar(&o.groups, "groups", "", "member groups, comma-separated")
		flags.StringSliceVar(&o.anycastIPs, "anycast-ips", nil, "exact service addresses; comma-separated or repeated")
		flags.TextVar(&o.v4, "ipv4", netip.Addr{}, "overlay IPv4 address")
		flags.TextVar(&o.v6, "ipv6", netip.Addr{}, "overlay IPv6 address")
		command.Required(cmd, "ipv4", "ipv6")
	case "ca":
		flags.StringVar(&o.groups, "permit-groups", "", "groups delegated to a site CA, comma-separated")
		flags.StringVar(&o.network, "network", "", "new cluster network")
		flags.BoolVar(&o.cluster, "cluster", false, "create a cluster authority")
		flags.StringSliceVar(&o.pools, "anycast-pools", nil, "delegated service prefixes; comma-separated or repeated")
		flags.StringSliceVar(&o.permitted, "permit-ips", nil, "delegated IP ranges; comma-separated or repeated")
		command.Required(cmd, "name")
		cmd.MarkFlagsRequiredTogether("cluster", "network")
	}
	if role == "root" || role == "ca" {
		if role == "root" {
			flags.IntVar(&o.depth, "path-len", 2, "maximum intermediate CA depth (-1 for unlimited)")
		} else {
			flags.IntVar(&o.depth, "path-len", 0, "maximum intermediate CA depth (defaults to 1 for cluster CAs and 0 otherwise, -1 for unlimited)")
		}
		names := make([]string, len(signatureAlgorithms))
		for i, algorithm := range signatureAlgorithms {
			names[i] = algorithm.String()
		}
		command.Enum(cmd, &o.signature, "signature-algorithm", "", "CA certificate signature algorithm", names...)
	}
	cmd.RunE = o.run
	return cmd
}

func (o *issueOptions) run(cmd *cobra.Command, _ []string) error {
	if o.password.stdin && o.src == "-" {
		return errors.New("--password-stdin requires --in FILE so the CSR has a separate input")
	}
	if o.days <= 0 {
		return errors.New("--days must be positive")
	}
	profile := pki.CAProfile{MaxPathLen: o.depth}
	if profile.MaxPathLen < -1 {
		return errors.New("--path-len must be at least -1")
	}
	scope := pki.Scope{Cluster: o.cluster, Network: o.network}
	if cmd.Flags().Changed("groups") || cmd.Flags().Changed("permit-groups") {
		scope.Groups = strings.Split(o.groups, ",")
	}
	if scope.Cluster != (scope.Network != "") {
		return errors.New("--cluster and --network must be used together")
	}
	if scope.Cluster && !cmd.Flags().Changed("path-len") {
		profile.MaxPathLen = 1
	}
	for _, algorithm := range signatureAlgorithms {
		if o.signature == algorithm.String() {
			profile.SignatureAlgorithm = algorithm
			break
		}
	}
	var err error
	if scope.RoutedPrefixes, err = parseList(o.routes, netip.ParsePrefix); err != nil {
		return fmt.Errorf("--routes: %w", err)
	}
	if scope.AnycastIPs, err = parseList(o.anycastIPs, netip.ParseAddr); err != nil {
		return fmt.Errorf("--anycast-ips: %w", err)
	}
	if scope.AnycastPools, err = parseList(o.pools, netip.ParsePrefix); err != nil {
		return fmt.Errorf("--anycast-pools: %w", err)
	}
	if profile.PermittedIPs, err = parseList(o.permitted, netip.ParsePrefix); err != nil {
		return fmt.Errorf("--permit-ips: %w", err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	profile.Subject = pkix.Name{CommonName: o.name}
	profile.NotBefore, profile.NotAfter = now, now.AddDate(0, 0, o.days)
	chain, err := o.issue(cmd, profile, scope)
	if err != nil {
		return err
	}
	var bundle bytes.Buffer
	for _, cert := range chain {
		if err := pem.Encode(&bundle, &pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}); err != nil {
			return err
		}
	}
	return writeOutput(o.dst, bundle.Bytes(), cmd.OutOrStdout())
}

func (o *issueOptions) issue(cmd *cobra.Command, profile pki.CAProfile, scope pki.Scope) ([]*x509.Certificate, error) {
	if o.role == "root" {
		signer, err := o.password.readKey(cmd, o.keyFile)
		if err != nil {
			return nil, err
		}
		root, err := pki.CreateRoot(signer, profile)
		if err != nil {
			return nil, err
		}
		return []*x509.Certificate{root}, nil
	}
	chain, err := readChain(o.caFile)
	if err != nil {
		return nil, err
	}
	if (o.role == "ca" || o.role == "grant") && !scope.Cluster {
		for _, cert := range chain {
			parent, present, err := pki.CertificateScope(cert)
			if err != nil {
				return nil, err
			}
			if present {
				scope.Network = parent.Network
				break
			}
		}
		if scope.Network == "" && o.role == "grant" {
			return nil, errors.New("expected a cluster CA in the issuer chain")
		}
	}
	if o.role == "ca" && len(scope.Groups) > 0 && (scope.Cluster || scope.Network == "") {
		return nil, errors.New("--permit-groups requires a site CA")
	}
	if o.role == "ca" && (scope.Network != "" || len(scope.RoutedPrefixes)+len(scope.AnycastPools) != 0) {
		profile.Scope = &scope
	}
	signer, err := o.password.readKey(cmd, o.keyFile)
	if err != nil {
		return nil, err
	}
	ca := pki.Issuer{Chain: chain, Signer: signer, CRLURLs: o.crlURLs, OCSPURLs: o.ocspURLs}
	if err := ca.Validate(profile.NotBefore); err != nil {
		return nil, err
	}
	for _, parent := range chain {
		if parent.NotAfter.Before(profile.NotAfter) {
			profile.NotAfter = parent.NotAfter
		}
	}
	request, err := readInput(o.src, cmd.InOrStdin())
	if err != nil {
		return nil, err
	}
	if trimmed := bytes.TrimSpace(request); bytes.HasPrefix(trimmed, []byte("-----BEGIN")) {
		block, rest := pem.Decode(trimmed)
		if block == nil || block.Type != "CERTIFICATE REQUEST" || len(bytes.TrimSpace(rest)) != 0 {
			return nil, errors.New("expected one CERTIFICATE REQUEST")
		}
		request = block.Bytes
	}
	csr, err := x509.ParseCertificateRequest(request)
	if err != nil {
		return nil, err
	}
	var leaf *x509.Certificate
	switch o.role {
	case "node":
		leaf, err = ca.IssueNode(csr, o.approved, profile.NotBefore, profile.NotAfter)
	case "ca":
		leaf, err = ca.IssueCA(csr, profile, o.approved)
	case "grant":
		leaf, err = ca.IssueGrant(csr, pki.GrantProfile{
			Name: o.name, IPv4: o.v4, IPv6: o.v6, Scope: scope,
			PublicKeyHash: o.approved, NotBefore: profile.NotBefore, NotAfter: profile.NotAfter,
		})
	}
	if err != nil {
		return nil, err
	}
	// Signing bundles include the root. Wire credentials end at the last intermediate.
	if o.role != "ca" {
		chain = chain[:len(chain)-1]
	}
	return append([]*x509.Certificate{leaf}, chain...), nil
}

func parseList[T any](items []string, parse func(string) (T, error)) ([]T, error) {
	values := make([]T, 0, len(items))
	for _, item := range items {
		value, err := parse(item)
		if err != nil {
			return nil, err
		}
		values = append(values, value)
	}
	return values, nil
}
