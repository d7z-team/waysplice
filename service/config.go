package service

import (
	"bytes"
	"cmp"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/internal/keyfile"
	"gopkg.d7z.net/waysplice/internal/limits"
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
	root, cluster, grant *x509.Certificate
	identity             pki.Identity
}

func (c credentialFiles) load(profile *Profile, password func() (string, error)) (deploymentCredentials, error) {
	var set deploymentCredentials
	var err error
	if profile == nil {
		profile = &Profile{}
		if profile.Root, err = limits.CertificateFile.ReadFile(c.RootCA); err != nil {
			return set, err
		}
		if profile.Key, err = limits.KeyFile.ReadFile(c.Key); err != nil {
			return set, err
		}
		defer clear(profile.Key)
		if profile.Node, err = limits.CertificateFile.ReadFile(c.Cert); err != nil {
			return set, err
		}
		if profile.Grant, err = limits.CertificateFile.ReadFile(c.Grant); err != nil {
			return set, err
		}
	}
	set.root, err = parseCertificate(c.RootCA, profile.Root)
	if err != nil {
		return set, err
	}
	var pass string
	if keyfile.Encrypted(profile.Key) && password != nil {
		if pass, err = password(); err != nil {
			return set, err
		}
	}
	key, err := pki.ParseKeyPEM(profile.Key, pass)
	if err != nil {
		return set, fmt.Errorf("%s: %w", c.Key, err)
	}
	if err := set.readChains(c, profile); err != nil {
		return set, err
	}
	if !pki.MatchesKey(key, set.Node.Leaf) {
		return set, errors.New("node key does not match certificate")
	}
	if !pki.MatchesKey(key, set.grant) {
		return set, errors.New("node key does not match grant")
	}
	set.identity, err = pki.ReadIdentity(set.grant)
	if err != nil {
		return set, fmt.Errorf("%s: %w", c.Grant, err)
	}
	set.Node.PrivateKey = key
	return set, nil
}

func (set *deploymentCredentials) readChains(c credentialFiles, profile *Profile) error {
	certs, err := parseChain(c.Cert, profile.Node)
	if err != nil {
		return err
	}
	set.Node.Leaf = certs[0]
	for _, cert := range certs {
		set.Node.Certificate = append(set.Node.Certificate, cert.Raw)
	}
	chain, err := parseChain(c.Grant, profile.Grant)
	if err != nil {
		return err
	}
	if len(chain) < 2 {
		return errors.New("grant requires a leaf and its cluster CA")
	}
	for _, cert := range chain {
		set.Grant = append(set.Grant, cert.Raw)
	}
	set.cluster, set.grant = chain[len(chain)-1], chain[0]
	return nil
}

func (c *settings) resolve(path string) string {
	if filepath.IsAbs(path) {
		return filepath.Clean(path)
	}
	return filepath.Join(filepath.Dir(c.path), path)
}

// Read the profile once so settings and credentials always come from the same
// snapshot. Standalone YAML can reload separate credentials even if parsing fails.
func (opts Options) readSettings(path string) (*settings, *Profile, error) {
	var profile *Profile
	var file io.Reader
	if opts.Profile != nil {
		profile = opts.Profile()
		if profile == nil {
			return nil, nil, errors.New("missing profile")
		}
		if err := limits.Profile.Check(profile.size()); err != nil {
			return nil, nil, err
		}
		path = profileConfig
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
		switch strings.ToLower(filepath.Ext(path)) {
		case ".waysplice", ".zip":
			profile, err = ReadProfile(f)
			if err != nil {
				return nil, nil, fmt.Errorf("%s: %w", path, err)
			}
			if name := profile.MissingFile(); name != "" {
				return nil, nil, fmt.Errorf("%s: missing %s", path, name)
			}
			file = bytes.NewReader(profile.Config)
		}
	}
	c, err := decodeSettings(path, file, profile)
	if err != nil {
		return nil, profile, err
	}
	if profile == nil {
		c.PKI.RootCA = c.resolve(c.PKI.RootCA)
		c.PKI.Cert = c.resolve(c.PKI.Cert)
		c.PKI.Key = c.resolve(c.PKI.Key)
		c.PKI.Grant = c.resolve(c.PKI.Grant)
	} else if c.Interface.Mode == "tun" {
		switch {
		case opts.OpenInterface != nil || runtime.GOOS != "linux" && runtime.GOOS != "windows":
			c.Interface.Mode = "external"
		case runtime.GOOS == "linux":
			c.Interface.RouteTable = 31842
			c.policyMark = 0x5753
			c.Transport.SocketMark = c.policyMark
		}
	}
	return c, profile, nil
}

func decodeSettings(path string, file io.Reader, profile *Profile) (*settings, error) {
	c := settings{path: path, portable: profile != nil}
	decoder := yaml.NewDecoder(file)
	decoder.KnownFields(true)
	if err := decoder.Decode(&c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return nil, fmt.Errorf("%s: expected a single YAML document", path)
	}
	if profile == nil {
		c.Interface.Mode = cmp.Or(c.Interface.Mode, "netstack")
	} else if err := c.configureProfile(profile); err != nil {
		return nil, err
	}
	for _, credential := range []struct {
		path        *string
		name, field string
	}{
		{&c.PKI.RootCA, profileRoot, "root_ca"},
		{&c.PKI.Cert, profileNode, "cert"},
		{&c.PKI.Key, profileKey, "key"},
		{&c.PKI.Grant, profileGrant, "grant"},
	} {
		*credential.path = cmp.Or(*credential.path, credential.name)
		if profile != nil && *credential.path != credential.name {
			return nil, fmt.Errorf("pki.%s: expected %s in profile", credential.field, credential.name)
		}
	}
	return &c, nil
}

func loadConfig(path string, opts Options) (*config, error) {
	file, profile, err := opts.readSettings(path)
	if err != nil {
		return nil, err
	}
	c := &config{settings: file, host: opts, logger: log.New(cmp.Or(opts.Diagnostics, io.Discard), "", 0)}
	set, err := c.PKI.load(profile, opts.KeyPassword)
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
	if err := c.configure(profile); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *config) configure(profile *Profile) error {
	var err error
	c.opts.MaxSessions = c.MaxSessions
	c.opts.MaxCircuits = cmp.Or(c.MaxCircuits, waysplice.DefaultMaxCircuits)
	c.opts.InboundCircuitLimits.Default = cmp.Or(c.CircuitsPerNeighbor, c.opts.MaxCircuits/2+c.opts.MaxCircuits%2)
	c.opts.Topology, err = c.topology(c.identity)
	if err != nil {
		return err
	}
	if c.opts.Firewall, err = profile.firewall(c.settings); err != nil {
		return err
	}
	if c.opts.PathPolicy, err = profile.pathPolicy(c.settings); err != nil {
		return fmt.Errorf("path_policy: %w", err)
	}
	c.Firewall, c.PathPolicy = yaml.Node{}, yaml.Node{}
	if err := c.prepareTransport(); err != nil {
		return err
	}
	if c.bindings, err = parseForwardBindings(c.Forwards, c.identity.Addresses, c.AnycastIPs); err != nil {
		return err
	}
	return nil
}
