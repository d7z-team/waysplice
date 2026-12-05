// Package pki provides certificate issuance and renewal service commands.
package pki

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.d7z.net/waysplice/internal/atomicfile"
	"gopkg.d7z.net/waysplice/pki"
	"gopkg.d7z.net/waysplice/pki/issuer"
	"gopkg.d7z.net/waysplice/pki/renewal"
)

func input(path string, in io.Reader) ([]byte, error) {
	if path != "-" {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer f.Close() //nolint:errcheck // The input file is read-only.
		in = f
	}
	b, err := io.ReadAll(io.LimitReader(in, (4<<20)+1))
	if len(b) > (4 << 20) {
		return nil, errors.New("oversized input")
	}
	return b, err
}

func save(path string, b []byte, out io.Writer) error {
	if path == "-" {
		_, err := out.Write(b)
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	err = errors.Join(err, f.Close())
	if err != nil {
		return errors.Join(err, os.Remove(path))
	}
	return atomicfile.SyncDir(filepath.Dir(path))
}

func readPassword(path string) (string, error) {
	if path == "" {
		return "", nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	password := strings.TrimRight(string(b), "\r\n")
	if password == "" {
		return "", errors.New("password file must not be empty")
	}
	return password, nil
}

func readKey(path, passwordFile string) (crypto.Signer, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	password, err := readPassword(passwordFile)
	if err != nil {
		return nil, err
	}
	return issuer.ParseKey(b, password)
}

func readChain(path string) ([]*x509.Certificate, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return pki.ParseCertificatesPEM(b)
}

// Run executes a PKI command and observes ctx during service operation.
func Run(ctx context.Context, args []string, in io.Reader, out, diagnostics io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: waysplice pki <command> [flags]; run with --help for commands")
	}
	if len(args) == 1 && (args[0] == "-h" || args[0] == "--help") {
		_, err := fmt.Fprintln(out, help)
		return err
	}
	op := args[0]
	if op == "init" || op == "serve" || op == "revoke" || op == "crl" || op == "status" || op == "unblock" || op == "rebind" || op == "inventory" {
		return runIssuer(ctx, args, out, diagnostics)
	}
	if op == "inspect" || op == "export" || op == "verify" {
		return runInspection(args, in, out, diagnostics)
	}
	role := ""
	if op == "issue" {
		if len(args) < 2 || (args[1] != "node" && args[1] != "grant" && args[1] != "ca") {
			return errors.New("usage: waysplice pki issue {node|grant|ca} [flags]")
		}
		role = args[1]
		args = append([]string{op}, args[2:]...)
	}
	fs := flag.NewFlagSet("waysplice pki "+op, flag.ContinueOnError)
	fs.SetOutput(diagnostics)
	setUsage(fs, op)
	var key, caFile, caKey, src, dst, alg, name, approved string
	var crlURLs []string
	var stateDir, passwordFile string
	var v4, v6 netip.Addr
	var scope pki.Scope
	var profile pki.CAProfile
	var days int
	if op == "keygen" || op == "root" || op == "request" || op == "issue" {
		fs.StringVar(&passwordFile, "password-file", "", "non-empty PKCS#8 key password file")
	}
	if op == "root" || op == "issue" {
		fs.StringVar(&stateDir, "state", "", "CA state directory (default: .waysplice/issuers/signing-identity)")
	}
	if op == "issue" {
		fs.StringVar(&src, "in", "-", "input path or stdin")
	}
	if op == "keygen" {
		fs.StringVar(&dst, "out", "-", "private key output file (required)")
	} else {
		fs.StringVar(&dst, "out", "-", "new output file or stdout")
	}
	switch op {
	case "keygen":
		fs.StringVar(&alg, "algorithm", "ed25519", "ed25519, p256, rsa or ml-dsa-44")
	case "root", "request":
		fs.StringVar(&key, "key", "", "local PKCS#8 private key")
		fs.StringVar(&name, "name", "", "subject common name")
	case "issue":
		fs.StringVar(&caFile, "ca", "", "issuing CA PEM chain")
		fs.Func("crl-url", "issuer CRL URI; repeat for multiple entrypoints", func(point string) error {
			if !pki.ValidCRLURL(point) {
				return fmt.Errorf("invalid CRL distribution point %q", point)
			}
			crlURLs = append(crlURLs, point)
			return nil
		})
		fs.StringVar(&caKey, "ca-key", "", "issuing CA key")
		if role != "node" {
			fs.StringVar(&name, "name", "", "approved subject common name")
		}
		fs.StringVar(&approved, "approved-key", "", "approved SHA-256 SPKI in hex")
		if role == "grant" {
			fs.Func("anycast-ips", "exact service addresses", listFlag(&scope.AnycastIPs, netip.ParseAddr))
			fs.TextVar(&v4, "ipv4", netip.Addr{}, "overlay IPv4 address")
			fs.TextVar(&v6, "ipv6", netip.Addr{}, "overlay IPv6 address")
		}
		if role != "node" {
			fs.Func("routes", "approved routed prefixes", listFlag(&scope.RoutedPrefixes, netip.ParsePrefix))
		}
		if role == "ca" {
			fs.StringVar(&scope.Network, "network", "", "new cluster network")
			fs.BoolVar(&scope.Cluster, "cluster", false, "create a cluster authority")
			fs.Func("anycast-pools", "delegated service prefixes", listFlag(&scope.AnycastPools, netip.ParsePrefix))
			fs.Func("permit-ips", "delegated IP ranges", listFlag(&profile.PermittedIPs, netip.ParsePrefix))
		}
	default:
		return fmt.Errorf("unknown command %q", op)
	}
	if op == "root" || op == "issue" {
		fs.IntVar(&days, "days", 30, "validity in days")
		defaultDepth := 0
		if op == "root" {
			defaultDepth = 2
		}
		if op == "root" || role == "ca" {
			fs.IntVar(&profile.MaxPathLen, "path-len", defaultDepth, "allowed intermediate CA depth")
			fs.Func("signature-algorithm", "CA certificate signature (e.g. SHA256-RSAPSS); default chosen by crypto/x509 for the issuer key", func(name string) error {
				for _, alg := range []x509.SignatureAlgorithm{
					x509.SHA256WithRSA, x509.SHA384WithRSA, x509.SHA512WithRSA,
					x509.SHA256WithRSAPSS, x509.SHA384WithRSAPSS, x509.SHA512WithRSAPSS,
					x509.ECDSAWithSHA256, x509.ECDSAWithSHA384, x509.ECDSAWithSHA512,
					x509.PureEd25519, x509.MLDSA44, x509.MLDSA65, x509.MLDSA87,
				} {
					if strings.EqualFold(name, alg.String()) {
						profile.SignatureAlgorithm = alg
						return nil
					}
				}
				return fmt.Errorf("unknown CA signature algorithm %q", name)
			})
		}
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
	if op == "issue" && scope.Cluster {
		explicit := false
		fs.Visit(func(f *flag.Flag) {
			if f.Name == "path-len" {
				explicit = true
			}
		})
		if !explicit {
			profile.MaxPathLen = 1
		}
	}
	now := time.Now().UTC().Truncate(time.Second)
	var data []byte
	var label string
	profile.Subject = pkix.Name{CommonName: name}
	profile.NotBefore, profile.NotAfter = now, now.AddDate(0, 0, days)
	var err error
	switch op {
	case "keygen":
		if dst == "-" {
			return errors.New("specify -out for private key")
		}
		password, e := readPassword(passwordFile)
		if e != nil {
			return e
		}
		k, e := pki.GenerateKey(alg)
		if e != nil {
			return e
		}
		data, err = issuer.EncodeKey(k, password)
	case "root":
		k, e := readKey(key, passwordFile)
		if e != nil {
			return e
		}
		c, e := pki.CreateRoot(k, profile)
		if e != nil {
			return e
		}
		if stateDir == "" {
			stateDir = defaultState(c)
		}
		opts := issuer.Options{Authority: pki.Issuer{Chain: []*x509.Certificate{c}, Signer: k}}
		if err = issuer.Initialize(ctx, stateDir, opts, issuer.Inventory{}); err != nil {
			return err
		}
		store, e := issuer.Open(ctx, stateDir, opts)
		if e != nil {
			return e
		}
		_, err = store.CRL(ctx, false)
		if err != nil {
			return err
		}
		data, label = c.Raw, "CERTIFICATE"
	case "request":
		k, e := readKey(key, passwordFile)
		if e != nil {
			return e
		}
		csr, err := pki.CreateCSR(k, pkix.Name{CommonName: name})
		if err != nil {
			return err
		}
		data, label = csr.Raw, "CERTIFICATE REQUEST"
	case "issue":
		chain, e := readChain(caFile)
		if e != nil {
			return e
		}
		if scope.Cluster != (scope.Network != "") || scope.Cluster && role != "ca" {
			return errors.New("use -cluster and -network together with -role ca")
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
		k, e := readKey(caKey, passwordFile)
		if e != nil {
			return e
		}
		ca := pki.Issuer{Chain: chain, Signer: k, CRLURLs: crlURLs}
		b, e := input(src, in)
		if e != nil {
			return e
		}
		request := b
		if bytes.HasPrefix(bytes.TrimSpace(request), []byte("-----BEGIN")) {
			block, rest := pem.Decode(request)
			if block == nil || block.Type != "CERTIFICATE REQUEST" || len(bytes.TrimSpace(rest)) != 0 {
				return errors.New("expected one CERTIFICATE REQUEST")
			}
			request = block.Bytes
		}
		csr, e := x509.ParseCertificateRequest(request)
		if e != nil {
			return e
		}
		var approvedKey pki.PeerID
		if e = approvedKey.UnmarshalText([]byte(approved)); e != nil {
			return errors.New("-approved-key requires a hex-encoded SHA-256 SPKI fingerprint")
		}
		if stateDir == "" {
			stateDir = defaultState(chain[0])
		}
		store, e := issuer.Open(ctx, stateDir, issuer.Options{Authority: ca})
		if e != nil {
			return e
		}
		switch role {
		case "node":
			data, err = store.IssueNode(ctx, csr, approvedKey, pki.NodeProfile{NotBefore: profile.NotBefore, NotAfter: profile.NotAfter})
		case "ca":
			data, err = store.IssueCA(ctx, csr, approvedKey, profile)
		case "grant":
			data, err = store.IssueGrant(ctx, csr, pki.GrantProfile{Name: name, IPv4: v4, IPv6: v6, Scope: scope, PublicKeyHash: approvedKey, NotBefore: profile.NotBefore, NotAfter: profile.NotAfter})
		}

	}
	if err != nil {
		return err
	}
	if label != "" {
		data = pem.EncodeToMemory(&pem.Block{Type: label, Bytes: data})
	}
	return save(dst, data, out)
}

func listFlag[T any](dst *[]T, parse func(string) (T, error)) func(string) error {
	return func(list string) error {
		values := []T{}
		if list != "" {
			for value := range strings.SplitSeq(list, ",") {
				v, err := parse(value)
				if err != nil {
					return err
				}
				values = append(values, v)
			}
		}
		*dst = values
		return nil
	}
}

func defaultState(c *x509.Certificate) string {
	return filepath.Join(".waysplice", "issuers", renewal.Fingerprint(bytes.Join([][]byte{c.RawSubject, c.RawSubjectPublicKeyInfo}, nil)))
}
