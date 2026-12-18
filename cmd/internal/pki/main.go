// Package pki provides offline credential commands.
package pki

import (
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

	"github.com/spf13/cobra"
)

func NewCommand() *cobra.Command {
	root := command.New("pki", "Create and verify credentials offline")
	root.RunE = func(cmd *cobra.Command, _ []string) error { return cmd.Help() }
	issue := command.New("issue", "Issue an independently approved credential offline")
	issue.RunE = func(cmd *cobra.Command, _ []string) error { return cmd.Help() }
	issue.AddCommand(
		newIssueCommand("node", "Issue an address-free node identity"),
		newIssueCommand("grant", "Issue cluster addresses and permissions"),
		newIssueCommand("ca", "Issue a delegated certificate authority"),
	)
	root.AddCommand(
		newKeyCommand("keygen", "Generate a local PKCS#8 private key"),
		newKeyCommand("request", "Create a PKCS#10 certificate request"),
		newIssueCommand("root", "Create an ordinary trust root"),
		issue, newInspectCommand(), newVerifyCommand(),
	)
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
			data, err = pki.EncodeKeyPEM(signer, secret)
			defer clear(data)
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
	tmp, err := atomicfile.Stage(path, b)
	if err != nil {
		return err
	}
	err = os.Link(tmp, path)
	cleanup := os.Remove(tmp)
	if err != nil {
		return errors.Join(err, cleanup)
	}
	return errors.Join(cleanup, atomicfile.SyncDir(filepath.Dir(path)))
}

func readChain(path string) ([]*x509.Certificate, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return pki.ParseCertificatesPEM(b)
}
