package service

import (
	"bytes"
	"crypto/x509"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/internal/keyfile"
	"gopkg.d7z.net/waysplice/internal/limits"
	"gopkg.d7z.net/waysplice/pki"

	"go.yaml.in/yaml/v3"
)

type credentialSources struct {
	RootCA string    `yaml:"root_ca,omitempty"`
	Cert   string    `yaml:",omitempty"`
	Key    keySource `yaml:",omitempty"`
	Grant  string    `yaml:",omitempty"`
}

type keySource string

func (k *keySource) UnmarshalYAML(n *yaml.Node) error {
	// YAML resolves aliases to their anchored scalar, which could also be
	// exposed in a public setting such as transport.alpn.
	if n.Anchor != "" || n.Kind != yaml.ScalarNode {
		return errors.New("pki.key: expected a path or PEM without YAML anchors or aliases")
	}
	return n.Decode((*string)(k))
}

func (c *settings) readPEM(value string, limit limits.File) ([]byte, error) {
	trimmed := strings.TrimSpace(value)
	if strings.ContainsAny(value, "\r\n") || strings.HasPrefix(trimmed, "-----") {
		if !strings.HasPrefix(trimmed, "-----BEGIN ") {
			return nil, errors.New("expected PEM block")
		}
		if err := limit.Check(len(value)); err != nil {
			return nil, err
		}
		return []byte(trimmed + "\n"), nil
	}
	if c.path == "" {
		return nil, errors.New("inline PEM required")
	}
	if !filepath.IsAbs(value) {
		value = filepath.Join(filepath.Dir(c.path), value)
	}
	return limit.ReadFile(value)
}

// Only an explicitly opened local configuration may reference other files.
func (c *settings) readCredentials(includeKey bool) (*Profile, error) {
	var p Profile
	read := func(name, value, fallback string, limit limits.File, dst *[]byte) error {
		if value == "" {
			if c.path == "" {
				return nil
			}
			value = fallback
		}
		data, err := c.readPEM(value, limit)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		*dst = data
		return nil
	}
	if err := read("pki.root_ca", c.pki.RootCA, profileRoot, limits.CertificateFile, &p.Root); err != nil {
		return nil, err
	}
	if err := read("pki.cert", c.pki.Cert, profileNode, limits.CertificateFile, &p.Node); err != nil {
		return nil, err
	}
	if err := read("pki.grant", c.pki.Grant, profileGrant, limits.CertificateFile, &p.Grant); err != nil {
		return nil, err
	}
	if includeKey {
		if err := read("pki.key", string(c.pki.Key), profileKey, limits.KeyFile, &p.Key); err != nil {
			return nil, err
		}
	}
	return &p, nil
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
	rootCA, clusterCA, grantLeaf *x509.Certificate
	identity                     pki.Identity
	cluster                      pki.Cluster
}

func (c *settings) loadCredentials(profile *Profile, password func() (string, error)) (deploymentCredentials, error) {
	var set deploymentCredentials
	var err error
	if profile == nil {
		profile, err = c.readCredentials(true)
		if err != nil {
			return set, err
		}
		defer clear(profile.Key)
	}
	if err := set.readMember(profile); err != nil {
		return set, err
	}
	err = set.loadKey(profile.Key, password)
	return set, err
}

func (set *deploymentCredentials) readMember(p *Profile) error {
	if err := set.readChains(p); err != nil {
		return err
	}
	if set.rootCA == nil {
		return errors.New("missing pki.root_ca")
	}
	member, err := pki.ReadIdentity(set.grantLeaf)
	if err != nil {
		return fmt.Errorf("pki.grant: %w", err)
	}
	cluster, err := pki.ReadClusterCA(set.clusterCA)
	if err != nil {
		return fmt.Errorf("pki.grant: %w", err)
	}
	set.identity, set.cluster = member, cluster
	return nil
}

func (set *deploymentCredentials) inspectKey(data []byte) error {
	if !keyfile.Encrypted(data) {
		return set.loadKey(data, nil)
	}
	if err := pki.ValidateEncryptedKeyPEM(data); err != nil {
		return fmt.Errorf("pki.key: %w", err)
	}
	return nil
}

func (set *deploymentCredentials) loadKey(data []byte, password func() (string, error)) error {
	var pass string
	if password != nil && keyfile.Encrypted(data) {
		var err error
		pass, err = password()
		if err != nil {
			return err
		}
	}
	key, err := pki.ParseKeyPEM(data, pass)
	if err != nil {
		return fmt.Errorf("pki.key: %w", err)
	}
	if !pki.MatchesKey(key, set.Node.Leaf) {
		return errors.New("node key does not match certificate")
	}
	set.Node.PrivateKey = key
	return nil
}

func (set *deploymentCredentials) readChains(profile *Profile) error {
	certs, err := parseChain("pki.cert", profile.Node)
	if err != nil {
		return err
	}
	set.Node.Leaf = certs[0]
	for _, cert := range certs {
		set.Node.Certificate = append(set.Node.Certificate, cert.Raw)
	}
	chain, err := parseChain("pki.grant", profile.Grant)
	if err != nil {
		return err
	}
	if len(chain) < 2 {
		return errors.New("grant requires a leaf and its cluster CA")
	}
	for _, cert := range chain {
		set.Grant = append(set.Grant, cert.Raw)
	}
	set.clusterCA, set.grantLeaf = chain[len(chain)-1], chain[0]
	if !bytes.Equal(set.grantLeaf.RawSubjectPublicKeyInfo, set.Node.Leaf.RawSubjectPublicKeyInfo) {
		return errors.New("node certificate does not match grant")
	}
	if len(profile.Root) > 0 {
		set.rootCA, err = parseCertificate("pki.root_ca", profile.Root)
		return err
	}
	return nil
}

func (set *deploymentCredentials) checkClusterCA() error {
	if err := set.clusterCA.CheckSignatureFrom(set.rootCA); err != nil {
		return fmt.Errorf("cluster CA signature: %w", err)
	}
	return nil
}
