package service

import (
	"cmp"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"runtime"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/internal/keyfile"
	"gopkg.d7z.net/waysplice/pki"

	"go.yaml.in/yaml/v3"
)

type config struct {
	logger *log.Logger
	*settings
	host           Options
	interfaceIndex int
	cluster        pki.Cluster
	opts           waysplice.Options
	bindings       []forwardBinding
}

func readChain(path string) ([]*x509.Certificate, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	certs, err := pki.ParseCertificatesPEM(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return certs, nil
}

func readCertificate(path string) (*x509.Certificate, error) {
	certs, err := readChain(path)
	if err != nil {
		return nil, err
	}
	if len(certs) != 1 {
		return nil, fmt.Errorf("%s: expected one certificate", path)
	}
	return certs[0], nil
}

type deploymentCredentials struct {
	waysplice.LocalCertificates
	root, cluster *x509.Certificate
	identity      pki.Identity
}

func (c credentialFiles) load() (deploymentCredentials, error) {
	var set deploymentCredentials
	root, err := readCertificate(c.RootCA)
	if err != nil {
		return set, err
	}
	set.root = root
	data, err := keyfile.Read(c.Key)
	if err != nil {
		return set, err
	}
	defer clear(data)
	key, err := pki.ParseKeyPEM(data, "")
	if err != nil {
		return set, fmt.Errorf("%s: %w", c.Key, err)
	}
	certs, err := readChain(c.Cert)
	if err != nil {
		return set, err
	}
	if !pki.MatchesKey(key, certs[0]) {
		return set, errors.New("node key does not match certificate")
	}
	set.Node = tls.Certificate{Leaf: certs[0], PrivateKey: key}
	for _, cert := range certs {
		set.Node.Certificate = append(set.Node.Certificate, cert.Raw)
	}
	chain, err := readChain(c.Grant)
	if err != nil {
		return set, err
	}
	if len(chain) < 2 {
		return set, errors.New("grant requires a leaf and its cluster CA")
	}
	if !pki.MatchesKey(key, chain[0]) {
		return set, errors.New("node key does not match grant")
	}
	for _, cert := range chain {
		set.Grant = append(set.Grant, cert.Raw)
	}
	set.cluster = chain[len(chain)-1]
	set.identity, err = pki.ReadIdentity(chain[0])
	if err != nil {
		return set, fmt.Errorf("%s: %w", c.Grant, err)
	}
	return set, nil
}

func (c *settings) resolve(path string) string {
	if filepath.IsAbs(path) {
		return filepath.Clean(path)
	}
	return filepath.Join(filepath.Dir(c.path), path)
}

func readSettings(path string) (*settings, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close() //nolint:errcheck // Input only.
	c := settings{path: path}
	decoder := yaml.NewDecoder(file)
	decoder.KnownFields(true)
	if err := decoder.Decode(&c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return nil, fmt.Errorf("%s: expected a single YAML document", path)
	}
	pkiPath := func(path, name string) string {
		return c.resolve(cmp.Or(path, filepath.Join("pki", name)))
	}
	c.PKI.RootCA = pkiPath(c.PKI.RootCA, "root.pem")
	c.PKI.Cert = pkiPath(c.PKI.Cert, "node.pem")
	c.PKI.Key = pkiPath(c.PKI.Key, "node.key")
	c.PKI.Grant = pkiPath(c.PKI.Grant, "grant.pem")
	c.Interface.Mode = cmp.Or(c.Interface.Mode, "netstack")
	return &c, nil
}

func loadConfig(path string, opts Options) (*config, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	file, err := readSettings(absolute)
	if err != nil {
		return nil, err
	}

	c := &config{settings: file, host: opts, logger: log.New(cmp.Or(opts.Diagnostics, io.Discard), "", 0)}
	set, err := c.PKI.load()
	if err != nil {
		return nil, err
	}
	auth := &c.opts.Auth
	auth.RootCA, auth.ClusterCA = set.root, set.cluster
	id := set.identity
	if err := auth.ClusterCA.CheckSignatureFrom(auth.RootCA); err != nil {
		return nil, fmt.Errorf("cluster CA signature: %w", err)
	}
	auth.Certificates = set.LocalCertificates
	c.cluster, err = pki.ReadClusterCA(auth.ClusterCA)
	if err != nil {
		return nil, err
	}
	c.opts.MaxSessions = c.MaxSessions
	c.opts.MaxCircuits = cmp.Or(c.MaxCircuits, waysplice.DefaultMaxCircuits)
	c.opts.InboundCircuitLimits.Default = cmp.Or(c.CircuitsPerNeighbor, c.opts.MaxCircuits/2+c.opts.MaxCircuits%2)
	c.opts.Topology, err = c.topology(id)
	if err != nil {
		return nil, err
	}
	if c.opts.Firewall, err = parseFirewall(c.Firewall); err != nil {
		return nil, err
	}
	c.Firewall = yaml.Node{}
	if c.opts.PathPolicy, err = c.PathPolicy.parse(); err != nil {
		return nil, fmt.Errorf("path_policy: %w", err)
	}
	if c.Interface.Mode == "tun" && runtime.GOOS != "linux" {
		return nil, errors.New("TUN requires Linux")
	}
	if err := c.prepareTransport(); err != nil {
		return nil, err
	}
	if c.bindings, err = c.forwardBindings(id.Addresses); err != nil {
		return nil, err
	}
	return c, nil
}
