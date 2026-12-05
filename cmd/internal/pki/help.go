package pki

import (
	"flag"
	"fmt"
)

const help = `Usage: waysplice pki <command> [flags]

Commands:
  keygen     Generate a local PKCS#8 private key
  root       Create a root and initialize its local state
  request    Create a signed PKCS#10 request
  issue      Issue node, grant or ca credentials entirely offline
  init       Initialize a new CA or import a complete inventory
  serve      Publish renewal and CRL endpoints
  revoke     Revoke a certificate, successors or public key
  unblock    Permit future issuance for a blocked public key
  rebind     Install a new chain for the same signing identity
  inventory  Export complete logical issuance and revocation state
  crl        Export or refresh the signed full CRL
  status     Read committed CA history without its private key
  inspect    Inspect public-key and certificate fingerprints
  export     Extract a public certificate as PEM or DER
  verify     Verify a chain offline and optionally match a public key

Run waysplice pki <command> --help for flags.
See docs/cli.md for the complete reference.`

var commandHelp = map[string]string{
	"keygen":    "Generate a local PKCS#8 private key. --out must name a new file.",
	"root":      "Create an ordinary root and initialize its local history.",
	"request":   "Create a PKCS#10 CSR with the applicant's local private key.",
	"issue":     "Usage: waysplice pki issue {node|grant|ca} --ca CHAIN --ca-key KEY --approved-key HEX [flags]\nSigning is offline. CRL URLs are only written into the certificate.",
	"init":      "Initialize with --first, or import a complete --inventory JSON file. A CRL alone is insufficient.",
	"serve":     "Publish POST /v1/renew and GET /v1/crl. Optional --tls-cert and --tls-key enable HTTPS.",
	"revoke":    "Choose --cert, --serial or --peer. --successors explicitly includes automatic renewals.",
	"unblock":   "Permit future issuance for --peer without undoing serial withdrawals.",
	"rebind":    "Bind --new-ca to existing history. The signing key and subject must remain unchanged.",
	"inventory": "Export the complete certificate inventory, withdrawals and renewal mappings as JSON.",
	"crl":       "Export a full DER CRL. --refresh explicitly publishes a new numbered snapshot.",
	"status":    "Read committed CA history using the public CA chain, including expired authorities.",
	"inspect":   "Inspect the first certificate, CSR or key. --fingerprint selects spki or certificate. --format selects text or json.",
	"export":    "Extract the first public certificate. --format selects pem or der.",
	"verify":    "Verify a chain offline. --peer optionally matches a key. Grant verification also requires --cluster-ca.",
}

func setUsage(f *flag.FlagSet, command string) {
	f.Usage = func() {
		_, _ = fmt.Fprintln(f.Output(), commandHelp[command])
		_, _ = fmt.Fprintln(f.Output(), "\nFlags:")
		f.PrintDefaults()
	}
}
