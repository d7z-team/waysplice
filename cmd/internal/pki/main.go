// Package pki provides certificate issuance and certificate service commands.
package pki

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"path/filepath"

	"gopkg.d7z.net/waysplice/cmd/internal/command"
	"gopkg.d7z.net/waysplice/internal/atomicfile"
	"gopkg.d7z.net/waysplice/pki"
	"gopkg.d7z.net/waysplice/pki/issuer"
	"gopkg.d7z.net/waysplice/pki/renewal"

	"github.com/spf13/cobra"
)

func NewCommand() *cobra.Command {
	root := command.New("pki", "Issue credentials and manage a single signing authority")
	root.RunE = func(cmd *cobra.Command, _ []string) error { return cmd.Help() }
	for _, spec := range []struct{ name, short string }{
		{"keygen", "Generate a local PKCS#8 private key"},
		{"request", "Create a PKCS#10 certificate request"},
	} {
		root.AddCommand(newKeyCommand(spec.name, spec.short))
	}
	root.AddCommand(newIssueCommand("root", "Create an ordinary root and initialize its history"))
	issue := command.New("issue", "Issue an independently approved credential offline")
	issue.RunE = func(cmd *cobra.Command, _ []string) error { return cmd.Help() }
	for _, spec := range []struct{ name, short string }{
		{"node", "Issue an address-free node identity"},
		{"grant", "Issue cluster addresses and permissions"},
		{"ca", "Issue a delegated certificate authority"},
	} {
		issue.AddCommand(newIssueCommand(spec.name, spec.short))
	}
	root.AddCommand(issue)
	for _, spec := range []struct{ name, short string }{
		{"init", "Initialize new CA state or import a complete inventory"},
		{"serve", "Publish renewal and CRL endpoints"},
		{"revoke", "Revoke a certificate, successors or public key"},
		{"unblock", "Permit future issuance for a blocked public key"},
		{"rebind", "Install a new chain for the same signing identity"},
		{"inventory", "Export complete logical authority state"},
		{"crl", "Export or refresh a signed full CRL"},
		{"status", "Read committed CA history with its public chain"},
	} {
		root.AddCommand(newIssuerCommand(spec.name, spec.short))
	}
	for _, spec := range []struct{ name, short string }{
		{"inspect", "Inspect a certificate, CSR or key"},
		{"export", "Extract a public certificate as PEM or DER"},
		{"verify", "Verify a credential offline"},
	} {
		root.AddCommand(newInspectionCommand(spec.name, spec.short))
	}
	return root
}

func newKeyCommand(kind, short string) *cobra.Command {
	cmd := command.New(kind, short)
	var keyFile, algorithm, name, dst string
	var password passwordInput
	flags := cmd.Flags()
	password.bind(cmd)
	command.Output(cmd, &dst, kind != "keygen")
	if kind == "keygen" {
		command.Enum(cmd, &algorithm, "algorithm", "ed25519", "private key algorithm", "ed25519", "p256", "rsa", "ml-dsa-44", "ml-dsa-65", "ml-dsa-87")
	} else {
		flags.StringVar(&keyFile, "key", "", "local PKCS#8 private key")
		flags.StringVar(&name, "name", "", "subject common name")
		command.Required(cmd, "key")
		command.Files(cmd, "key")
	}
	cmd.RunE = func(cmd *cobra.Command, _ []string) error {
		var data []byte
		if kind == "keygen" {
			if dst == "-" {
				return errors.New("--out must name a private key file")
			}
			secret, err := password.read(cmd, true)
			if err != nil {
				return err
			}
			signer, err := pki.GenerateKey(algorithm)
			if err != nil {
				return err
			}
			data, err = issuer.EncodeKey(signer, secret)
			if err != nil {
				return err
			}
		} else {
			signer, err := password.readKey(cmd, keyFile)
			if err != nil {
				return err
			}
			csr, err := pki.CreateCSR(signer, pkix.Name{CommonName: name})
			if err != nil {
				return err
			}
			data = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr.Raw})
		}
		return writeOutput(dst, data, cmd.OutOrStdout())
	}
	return cmd
}

func readInput(path string, in io.Reader) ([]byte, error) {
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

func writeOutput(path string, b []byte, out io.Writer) error {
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

func readChain(path string) ([]*x509.Certificate, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return pki.ParseCertificatesPEM(b)
}

func defaultStateDir(c *x509.Certificate) string {
	return filepath.Join(".waysplice", "issuers", renewal.Fingerprint(bytes.Join([][]byte{c.RawSubject, c.RawSubjectPublicKeyInfo}, nil)))
}
