package service

import (
	"bytes"
	"cmp"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/internal/keyfile"
	"gopkg.d7z.net/waysplice/pki"

	"go.yaml.in/yaml/v3"
)

type config struct {
	logger *log.Logger
	*settings
	host        Options
	checkUplink func() error
	cluster     pki.Cluster
	identity    pki.Identity
	opts        waysplice.Options
	bindings    []forwardBinding
}

func parseChain(name string, data []byte) ([]*x509.Certificate, error) {
	certs, err := pki.ParseCertificatesPEM(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return certs, nil
}

func parseCertificate(name string, data []byte) (*x509.Certificate, error) {
	certs, err := parseChain(name, data)
	if err != nil {
		return nil, err
	}
	if len(certs) != 1 {
		return nil, fmt.Errorf("%s: expected one certificate", name)
	}
	return certs[0], nil
}

type deploymentCredentials struct {
	waysplice.LocalCertificates
	root, cluster *x509.Certificate
	identity      pki.Identity
}

func (c credentialFiles) load(profile *Profile) (deploymentCredentials, error) {
	var set deploymentCredentials
	var err error
	if profile == nil {
		profile = &Profile{}
		if profile.Root, err = os.ReadFile(c.RootCA); err != nil {
			return set, err
		}
		if profile.Key, err = keyfile.Read(c.Key); err != nil {
			return set, err
		}
		defer clear(profile.Key)
		if profile.Node, err = os.ReadFile(c.Cert); err != nil {
			return set, err
		}
		if profile.Grant, err = os.ReadFile(c.Grant); err != nil {
			return set, err
		}
	}
	set.root, err = parseCertificate(c.RootCA, profile.Root)
	if err != nil {
		return set, err
	}
	key, err := pki.ParseKeyPEM(profile.Key, "")
	if err != nil {
		return set, fmt.Errorf("%s: %w", c.Key, err)
	}
	certs, err := parseChain(c.Cert, profile.Node)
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
	chain, err := parseChain(c.Grant, profile.Grant)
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

// Read the profile once so settings and credentials always come from the same
// snapshot. A file deployment can still reload credentials if its YAML is invalid.
func (opts Options) readSettings(path string) (*settings, *Profile, error) {
	var profile *Profile
	var file io.Reader
	if opts.Profile != nil {
		profile = opts.Profile()
		if profile == nil {
			return nil, nil, errors.New("missing profile")
		}
		path = "node.yml"
		file = bytes.NewReader(profile.Config)
	} else {
		abs, err := filepath.Abs(path)
		if err != nil {
			return nil, nil, err
		}
		path = abs
		f, err := os.Open(path)
		if err != nil {
			return nil, nil, err
		}
		defer f.Close() //nolint:errcheck // Input only.
		file = f
	}
	c := settings{path: path}
	decoder := yaml.NewDecoder(file)
	decoder.KnownFields(true)
	if err := decoder.Decode(&c); err != nil {
		return nil, profile, fmt.Errorf("%s: %w", path, err)
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return nil, profile, fmt.Errorf("%s: expected a single YAML document", path)
	}
	for _, credential := range []struct {
		path *string
		name string
	}{
		{&c.PKI.RootCA, "pki/root.pem"},
		{&c.PKI.Cert, "pki/node.pem"},
		{&c.PKI.Key, "pki/node.key"},
		{&c.PKI.Grant, "pki/grant.pem"},
	} {
		name := cmp.Or(*credential.path, credential.name)
		if profile == nil {
			name = c.resolve(name)
		} else if name != credential.name {
			return nil, profile, errors.New("profiles require standard pki/ paths")
		}
		*credential.path = name
	}
	if profile != nil {
		return &c, profile, c.configureProfile(profile, opts.OpenInterface != nil)
	}
	c.Interface.Mode = cmp.Or(c.Interface.Mode, "netstack")
	return &c, nil, nil
}

func loadConfig(path string, opts Options) (*config, error) {
	file, profile, err := opts.readSettings(path)
	if err != nil {
		return nil, err
	}
	c := &config{settings: file, host: opts, logger: log.New(cmp.Or(opts.Diagnostics, io.Discard), "", 0)}
	set, err := c.PKI.load(profile)
	if err != nil {
		return nil, err
	}
	auth := &c.opts.Auth
	auth.RootCA, auth.ClusterCA = set.root, set.cluster
	c.identity = set.identity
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
	c.opts.Topology, err = c.topology(c.identity)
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
	if err := c.prepareTransport(); err != nil {
		return nil, err
	}
	if c.bindings, err = parseForwardBindings(c.Forwards, c.identity.Addresses, c.AnycastIPs); err != nil {
		return nil, err
	}
	return c, nil
}
