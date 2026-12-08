package pki

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"gopkg.d7z.net/waysplice/cmd/internal/command"
	"gopkg.d7z.net/waysplice/pki"
	"gopkg.d7z.net/waysplice/pki/issuer"

	"github.com/spf13/cobra"
)

var signatureAlgorithms = []x509.SignatureAlgorithm{
	x509.SHA256WithRSA, x509.SHA384WithRSA, x509.SHA512WithRSA,
	x509.SHA256WithRSAPSS, x509.SHA384WithRSAPSS, x509.SHA512WithRSAPSS,
	x509.ECDSAWithSHA256, x509.ECDSAWithSHA384, x509.ECDSAWithSHA512,
	x509.PureEd25519, x509.MLDSA44, x509.MLDSA65, x509.MLDSA87,
}

func newIssueCommand(role, short string) *cobra.Command {
	cmd := command.New(role, short)
	flags := cmd.Flags()
	var keyFile, caFile, src, dst, name, signature, stateDir string
	var password passwordInput
	var approved pki.PeerID
	var routes, anycastIPs, pools, permitted, crlURLs []string
	var v4, v6 netip.Addr
	var scope pki.Scope
	var profile pki.CAProfile
	var days int
	password.bind(cmd)
	flags.StringVar(&stateDir, "state", "", "CA state directory (default: .waysplice/issuers/signing-identity)")
	flags.IntVar(&days, "days", 30, "validity in days")
	command.Directories(cmd, "state")
	command.Output(cmd, &dst, true)
	if role == "root" {
		flags.StringVar(&keyFile, "key", "", "local PKCS#8 private key")
		flags.StringVar(&name, "name", "", "subject common name")
		command.Required(cmd, "key", "name")
		command.Files(cmd, "key")
	} else {
		flags.StringVar(&caFile, "ca", "", "issuing CA PEM chain")
		flags.StringVar(&keyFile, "ca-key", "", "issuing CA key")
		flags.StringVar(&src, "in", "-", "input path or stdin")
		flags.StringArrayVar(&crlURLs, "crl-url", nil, "complete CRL URI; repeat for multiple entrypoints")
		flags.TextVar(&approved, "approved-key", pki.PeerID{}, "independently approved SHA-256 SPKI")
		flags.Lookup("approved-key").DefValue = ""
		command.Required(cmd, "ca", "ca-key", "approved-key")
		command.Files(cmd, "ca", "ca-key", "in")
		if role != "node" {
			flags.StringVar(&name, "name", "", "approved subject common name")
			flags.StringSliceVar(&routes, "routes", nil, "approved routed prefixes; comma-separated or repeated")
		}
	}
	switch role {
	case "grant":
		flags.StringSliceVar(&anycastIPs, "anycast-ips", nil, "exact service addresses; comma-separated or repeated")
		flags.TextVar(&v4, "ipv4", netip.Addr{}, "overlay IPv4 address")
		flags.TextVar(&v6, "ipv6", netip.Addr{}, "overlay IPv6 address")
		command.Required(cmd, "ipv4", "ipv6")
	case "ca":
		flags.StringVar(&scope.Network, "network", "", "new cluster network")
		flags.BoolVar(&scope.Cluster, "cluster", false, "create a cluster authority")
		flags.StringSliceVar(&pools, "anycast-pools", nil, "delegated service prefixes; comma-separated or repeated")
		flags.StringSliceVar(&permitted, "permit-ips", nil, "delegated IP ranges; comma-separated or repeated")
		command.Required(cmd, "name")
		cmd.MarkFlagsRequiredTogether("cluster", "network")
	}
	if role == "root" || role == "ca" {
		depth := 0
		if role == "root" {
			depth = 2
		}
		flags.IntVar(&profile.MaxPathLen, "path-len", depth, "intermediate CA depth (cluster default: 1; other subordinate CAs: 0)")
		names := make([]string, len(signatureAlgorithms))
		for i, algorithm := range signatureAlgorithms {
			names[i] = algorithm.String()
		}
		command.Enum(cmd, &signature, "signature-algorithm", "", "CA certificate signature algorithm", names...)
	}
	cmd.RunE = func(cmd *cobra.Command, _ []string) error {
		ctx, in, out := cmd.Context(), cmd.InOrStdin(), cmd.OutOrStdout()
		if password.stdin && src == "-" {
			return errors.New("--password-stdin requires --in FILE so the CSR has a separate input")
		}
		if days <= 0 {
			return errors.New("--days must be positive")
		}
		if profile.MaxPathLen < -1 {
			return errors.New("--path-len must be at least -1")
		}
		if scope.Cluster != (scope.Network != "") {
			return errors.New("--cluster and --network must be used together")
		}
		if scope.Cluster && !flags.Changed("path-len") {
			profile.MaxPathLen = 1
		}
		for _, algorithm := range signatureAlgorithms {
			if signature == algorithm.String() {
				profile.SignatureAlgorithm = algorithm
				break
			}
		}
		var err error
		if scope.RoutedPrefixes, err = parseList(routes, netip.ParsePrefix); err != nil {
			return fmt.Errorf("--routes: %w", err)
		}
		if scope.AnycastIPs, err = parseList(anycastIPs, netip.ParseAddr); err != nil {
			return fmt.Errorf("--anycast-ips: %w", err)
		}
		if scope.AnycastPools, err = parseList(pools, netip.ParsePrefix); err != nil {
			return fmt.Errorf("--anycast-pools: %w", err)
		}
		if profile.PermittedIPs, err = parseList(permitted, netip.ParsePrefix); err != nil {
			return fmt.Errorf("--permit-ips: %w", err)
		}
		for _, point := range crlURLs {
			if !pki.ValidCRLURL(point) {
				return fmt.Errorf("invalid CRL distribution point %q", point)
			}
		}
		now := time.Now().UTC().Truncate(time.Second)
		profile.Subject = pkix.Name{CommonName: name}
		profile.NotBefore, profile.NotAfter = now, now.AddDate(0, 0, days)
		if role == "root" {
			signer, err := password.readKey(cmd, keyFile)
			if err != nil {
				return err
			}
			root, err := pki.CreateRoot(signer, profile)
			if err != nil {
				return err
			}
			if stateDir == "" {
				stateDir = defaultStateDir(root)
			}
			opts := issuer.Options{Authority: pki.Issuer{Chain: []*x509.Certificate{root}, Signer: signer}}
			if err = issuer.Initialize(ctx, stateDir, opts, issuer.Inventory{}); err != nil {
				return err
			}
			store, err := issuer.Open(ctx, stateDir, opts)
			if err != nil {
				return err
			}
			_, err = store.CRL(ctx, false)
			if err != nil {
				return err
			}
			return writeOutput(dst, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw}), out)
		}
		chain, err := readChain(caFile)
		if err != nil {
			return err
		}
		if (role == "ca" || role == "grant") && !scope.Cluster {
			for _, cert := range chain {
				parent, present, err := pki.CertificateScope(cert)
				if err != nil {
					return err
				}
				if present {
					scope.Network = parent.Network
					break
				}
			}
			if scope.Network == "" && role == "grant" {
				return errors.New("expected a cluster CA in the issuer chain")
			}
		}
		if scope.Network != "" || len(scope.RoutedPrefixes)+len(scope.AnycastPools)+len(scope.AnycastIPs) != 0 {
			profile.Scope = &scope
		}
		signer, err := password.readKey(cmd, keyFile)
		if err != nil {
			return err
		}
		ca := pki.Issuer{Chain: chain, Signer: signer, CRLURLs: crlURLs}
		request, err := readInput(src, in)
		if err != nil {
			return err
		}
		if bytes.HasPrefix(bytes.TrimSpace(request), []byte("-----BEGIN")) {
			block, rest := pem.Decode(request)
			if block == nil || block.Type != "CERTIFICATE REQUEST" || len(bytes.TrimSpace(rest)) != 0 {
				return errors.New("expected one CERTIFICATE REQUEST")
			}
			request = block.Bytes
		}
		csr, err := x509.ParseCertificateRequest(request)
		if err != nil {
			return err
		}
		if stateDir == "" {
			stateDir = defaultStateDir(chain[0])
		}
		store, err := issuer.Open(ctx, stateDir, issuer.Options{Authority: ca})
		if err != nil {
			return err
		}
		var data []byte
		switch role {
		case "node":
			data, err = store.IssueNode(ctx, csr, approved, pki.NodeProfile{NotBefore: profile.NotBefore, NotAfter: profile.NotAfter})
		case "ca":
			data, err = store.IssueCA(ctx, csr, approved, profile)
		case "grant":
			data, err = store.IssueGrant(ctx, csr, pki.GrantProfile{Name: name, IPv4: v4, IPv6: v6, Scope: scope, PublicKeyHash: approved, NotBefore: profile.NotBefore, NotAfter: profile.NotAfter})
		}
		if err != nil {
			return err
		}
		return writeOutput(dst, data, out)
	}
	return cmd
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
