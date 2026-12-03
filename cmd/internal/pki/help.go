package pki

import (
	"flag"
	"fmt"
)

const help = `Usage: waysplice pki <command> [flags]

Commands:
  keygen   Generate a local PKCS#8 private key
  root     Create a root CA and initialize its state
  request  Create a PKCS#10 signing request
  issue    Issue a node, grant or CA certificate from an approved request
  init     Initialize a CA state directory
  serve    Run renewal, installation confirmation and CRL endpoints
  revoke   Revoke a direct certificate and its recorded successors
  crl      Export or refresh the full signed CRL
  status   Read committed CA history without a private key
  inspect  Inspect a certificate, request or key
  verify   Validate a certificate chain, purpose and expected public key

Run waysplice pki <command> --help for flags and examples.
See docs/cli.md for the complete command reference.`

var commandHelp = map[string]string{
	"keygen": `Generate a PKCS#8 private key. --out must name a new file.
Usage: waysplice pki keygen --out FILE [flags]
Example: waysplice pki keygen --algorithm ed25519 --out node.key`,
	"root": `Create an ordinary root CA and initialize its state directory.
Usage: waysplice pki root --key FILE --name TEXT [flags]
Example: waysplice pki root --key root.key --name "Identity Root" --out root.pem`,
	"request": `Create a signed PKCS#10 request using the applicant's local key.
Usage: waysplice pki request --key FILE [flags]
Example: waysplice pki request --key node.key --out node.csr`,
	"issue": `Issue a certificate from a signed request and an independently approved SPKI fingerprint.
Usage: waysplice pki issue --ca CHAIN --ca-key KEY --approved-key HEX [flags]
Roles:
  node (default): fixed subject; no network or CA delegation flags
  grant: --identity CHAIN --ipv4 IP --ipv6 IP; optional --name, --routes, --anycast-ips
  ca: --name TEXT; optional --path-len, --signature-algorithm
      cluster CA: --cluster --network NAME --permit-ips IPv4-CIDR,IPv6-CIDR
      site CA: --permit-ips IPv4-CIDR,IPv6-CIDR within the cluster delegation
      identity CA: ordinary root or identity CA issuer; no network flags
--routes and --anycast-pools define explicit CA delegation ceilings.
--path-len defaults to 1 for a cluster CA and 0 for other issued CAs.
--crl-url may repeat; comma-separated list flags replace earlier values.
Example: waysplice pki issue --ca root.pem --ca-key root.key --in node.csr --approved-key HEX --out node.pem`,
	"init": `Initialize an existing CA using exactly one history source.
Usage: waysplice pki init --ca CHAIN --key KEY {--first | --crl FILE} [flags]
--first declares the CA has no earlier issuance; --crl imports its full signed CRL.
Example: waysplice pki init --ca issuer-chain.pem --key issuer.key --first`,
	"serve": `Run renewal, installation confirmation and full CRL publication for one CA.
Usage: waysplice pki serve --ca CHAIN --key KEY [flags]
Expose the numeric loopback listener through mesh forwarding or an HTTPS proxy.
Example: waysplice pki serve --ca issuer-chain.pem --key issuer.key --state ./issuer-state --listen 127.0.0.1:8081`,
	"revoke": `Revoke a direct certificate or decimal serial and all recorded successors.
Usage: waysplice pki revoke --ca CHAIN --key KEY {--cert FILE | --serial DECIMAL} [flags]
The result is a DER CRL. Use --out FILE or redirect stdout to save it.
Example: waysplice pki revoke --ca issuer-chain.pem --key issuer.key --cert old.pem --reason 1 --out revoked.der`,
	"crl": `Export the current full DER CRL, refreshing it when due or explicitly requested.
Usage: waysplice pki crl --ca CHAIN --key KEY [flags]
Example: waysplice pki crl --ca issuer-chain.pem --key issuer.key --refresh --out current.der`,
	"status": `Read committed CA history as JSON using only the public CA chain.
Usage: waysplice pki status --ca CHAIN [flags]
Expired CAs can be inspected. This command queries CA files, not a running node.
Example: waysplice pki status --ca issuer-chain.pem --state ./issuer-state`,
	"inspect": `Inspect the first certificate, request or unencrypted key in PEM or DER input.
Usage: waysplice pki inspect [flags]
--fingerprint hashes public-key SPKI, not the complete certificate used by a CRL URI.
Example: waysplice pki inspect --in node.csr --fingerprint`,
	"verify": `Validate the current certificate chain, purpose and expected SPKI fingerprint.
Usage: waysplice pki verify --root FILE --peer HEX [--role grant --cluster-ca FILE] [flags]
Node verification checks both TLS purposes; grant verification pins the cluster CA.
Online admission additionally applies revocation and host policy.
Example: waysplice pki verify --root root.pem --peer HEX --in node.pem`,
}

func setUsage(f *flag.FlagSet, command string) {
	f.Usage = func() {
		_, _ = fmt.Fprintln(f.Output(), commandHelp[command])
		_, _ = fmt.Fprintln(f.Output(), "\nFlags:")
		f.PrintDefaults()
	}
}
