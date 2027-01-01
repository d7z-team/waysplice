package service

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strings"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/firewall"
	"gopkg.d7z.net/waysplice/internal/limits"
	"gopkg.d7z.net/waysplice/internal/policyyaml"
	"gopkg.d7z.net/waysplice/pki"

	"go.yaml.in/yaml/v3"
)

const (
	profileConfig = "node.yml"
	profileRoot   = "pki/root.pem"
	profileNode   = "pki/node.pem"
	profileGrant  = "pki/grant.pem"
	profileKey    = "pki/node.key"
)

// ErrProfileTooLarge indicates that a portable deployment exceeds the 2 MiB limit.
var ErrProfileTooLarge = limits.ErrProfileTooLarge

func (p *Profile) size() int {
	return len(p.Config) + len(p.Node) + len(p.Grant) + len(p.Root) + len(p.Key)
}

// MissingFile identifies the first missing component of a local deployment.
func (p *Profile) MissingFile() string {
	switch {
	case len(p.Config) == 0:
		return profileConfig
	case len(p.Root) == 0:
		return profileRoot
	case len(p.Node) == 0:
		return profileNode
	case len(p.Grant) == 0:
		return profileGrant
	case len(p.Key) == 0:
		return profileKey
	}
	return ""
}

func decodeSettings(path string, file io.Reader) (*settings, error) {
	// Inline pointers track the presence of each section. Even relay: false
	// supplies settings, whereas a PKI-only replacement must preserve them.
	var doc *struct {
		Credentials  *struct{ PKI credentialSources } `yaml:",inline"`
		Node         *settings                        `yaml:",inline"`
		UpstreamPeer yaml.Node                        `yaml:"upstream_peer"`
	}
	decoder := yaml.NewDecoder(file)
	decoder.KnownFields(true)
	name := cmp.Or(path, profileConfig)
	if err := decoder.Decode(&doc); err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	if doc == nil {
		return nil, fmt.Errorf("%s: expected a YAML mapping", name)
	}
	if err := decoder.Decode(new(yaml.Node)); err != io.EOF {
		return nil, fmt.Errorf("%s: expected a single YAML document", name)
	}
	c := doc.Node
	if c == nil {
		c = &settings{credentialsOnly: doc.Credentials != nil && doc.UpstreamPeer.IsZero()}
	}
	if doc.Credentials != nil {
		c.pki = doc.Credentials.PKI
		if path == "" && c.pki == (credentialSources{}) {
			return nil, errors.New("pki: expected inline certificates")
		}
	}
	if !doc.UpstreamPeer.IsZero() {
		var id string
		if doc.UpstreamPeer.Decode(&id) != nil || c.UpstreamPeer.UnmarshalText([]byte(id)) != nil || c.UpstreamPeer == (waysplice.PeerID{}) {
			return nil, errors.New("upstream_peer: expected a nonzero 64-digit hexadecimal PeerID")
		}
	}
	c.path = path
	c.Interface.Mode = cmp.Or(c.Interface.Mode, "netstack")
	if err := c.Transport.Listen.validate(); err != nil {
		return nil, err
	}
	if err := c.Forwarding.Validate(); err != nil {
		return nil, err
	}
	return c, nil
}

// ReadProfile separates inline PEM from node settings without opening local files.
// A certificate-only replacement leaves Config nil. Validate the completed
// profile with Check or Start before relying on its credentials.
func ReadProfile(in io.Reader) (*Profile, error) {
	raw, err := limits.Profile.Read(in)
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	c, err := decodeSettings("", bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	p, err := c.readCredentials(true)
	if err != nil {
		return nil, err
	}
	if c.credentialsOnly && p.Key == nil {
		return p, nil
	}
	if err := c.configureProfile(p); err != nil {
		return nil, err
	}
	p.Config, err = c.marshalConfig(p, nil)
	if err != nil {
		return nil, err
	}
	return p, nil
}

// ExportConfig expands credential and deny-list paths relative to the YAML file.
// With includeKey false it skips the key file. Encrypted keys remain encrypted.
func ExportConfig(path string, includeKey bool) ([]byte, error) {
	c, err := readSettingsFile(path)
	if err != nil {
		return nil, err
	}
	p, err := c.readCredentials(includeKey)
	if err != nil {
		return nil, err
	}
	defer clear(p.Key)
	var set deploymentCredentials
	if err := set.readMember(p); err != nil {
		return nil, err
	}
	if err := set.checkClusterCA(); err != nil {
		return nil, err
	}
	if includeKey {
		if err := set.inspectKey(p.Key); err != nil {
			return nil, err
		}
	}
	if err := c.inlineDeniedCertificates(); err != nil {
		return nil, err
	}
	c.Transport.TCPFallback, c.Transport.UDPFallback = netip.AddrPort{}, netip.AddrPort{}
	return c.marshalConfig(p, &set)
}

func (p *Profile) inlinePEM() credentialSources {
	block := func(data []byte) string {
		if len(data) == 0 {
			return ""
		}
		return strings.ReplaceAll(strings.TrimSpace(string(data)), "\r\n", "\n") + "\n"
	}
	return credentialSources{RootCA: block(p.Root), Cert: block(p.Node), Grant: block(p.Grant), Key: keySource(block(p.Key))}
}

func (p *Profile) effectiveSettings() (*settings, error) {
	if p == nil {
		return nil, errors.New("missing profile")
	}
	if err := limits.Profile.Check(p.size()); err != nil {
		return nil, err
	}
	c, err := decodeSettings("", bytes.NewReader(p.Config))
	if err != nil {
		return nil, err
	}
	if c.pki != (credentialSources{}) {
		return nil, errors.New("profile settings must not contain pki credentials")
	}
	if err := c.configureProfile(p); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *settings) marshalConfig(p *Profile, set *deploymentCredentials) ([]byte, error) {
	if err := validateForwardProtocols(c.Forwards); err != nil {
		return nil, err
	}
	var credentials credentialSources
	var cluster pki.Cluster
	var local waysplice.PeerID
	if set != nil {
		credentials = p.inlinePEM()
		cluster, local = set.cluster, set.identity.ID
	}
	if c.UpstreamPeer != (waysplice.PeerID{}) {
		if _, err := c.parseStaticPeers(cluster, local); err != nil {
			return nil, err
		}
	}
	paths, err := p.pathPolicy(c)
	if err != nil {
		return nil, fmt.Errorf("path_policy: %w", err)
	}
	filter, err := p.firewall(c)
	if err != nil {
		return nil, err
	}
	if _, err := firewall.Compile(filter); err != nil {
		return nil, err
	}
	return c.marshal(credentials, paths, filter)
}

func (fields *nodeFields) marshal(credentials credentialSources, paths waysplice.PathPolicy, filter firewall.Config) ([]byte, error) {
	var rules *firewall.Config
	if !filter.Equal(firewall.Config{}) {
		rules = &filter
	}
	var upstream *waysplice.PeerID
	if fields.UpstreamPeer != (waysplice.PeerID{}) {
		upstream = &fields.UpstreamPeer
	}
	data, err := yaml.Marshal(struct {
		PKI          credentialSources `yaml:",omitempty"`
		nodeFields   `yaml:",inline"`
		UpstreamPeer *waysplice.PeerID     `yaml:"upstream_peer,omitempty"`
		PathPolicy   policyyaml.PathPolicy `yaml:"path_policy,omitempty"`
		Firewall     *firewall.Config      `yaml:",omitempty"`
	}{
		PKI:          credentials,
		nodeFields:   *fields,
		UpstreamPeer: upstream,
		PathPolicy:   policyyaml.PathPolicy(paths),
		Firewall:     rules,
	})
	if err != nil {
		return nil, err
	}
	if err := limits.Profile.Check(len(data)); err != nil {
		clear(data)
		return nil, err
	}
	return data, nil
}

// ExportYAML includes effective settings, both chains, the root and the original node key.
func (p Profile) ExportYAML() ([]byte, error) {
	if name := p.MissingFile(); name != "" {
		return nil, fmt.Errorf("missing %s", name)
	}
	return p.marshalDeployment()
}

// ExportSigned delivers public credentials, optionally with deployment settings.
// Omit Config for a same-key replacement. The node key is always excluded.
func (p Profile) ExportSigned() ([]byte, error) {
	p.Key = nil
	if len(p.Config) > 0 {
		return p.marshalDeployment()
	}
	var set deploymentCredentials
	if err := set.readChains(&p); err != nil {
		return nil, err
	}
	return (&nodeFields{}).marshal(p.inlinePEM(), waysplice.PathPolicy{}, firewall.Config{})
}

func (p *Profile) marshalDeployment() ([]byte, error) {
	c, err := p.effectiveSettings()
	if err != nil {
		return nil, err
	}
	var set deploymentCredentials
	if err := set.readMember(p); err != nil {
		return nil, err
	}
	return c.marshalConfig(p, &set)
}

// ExportTemplate returns effective settings without credentials.
// A non-nil slice overrides the corresponding deny list, even when empty.
func (p Profile) ExportTemplate(replace *DenyList) ([]byte, error) {
	c, err := p.effectiveSettings()
	if err != nil {
		return nil, err
	}
	if replace != nil {
		if replace.DenyPeers != nil {
			c.Trust.DenyPeers = replace.DenyPeers
		}
		if replace.DenyCertificates != nil {
			c.Trust.DenyCertificates = replace.DenyCertificates
			if err := c.inlineDeniedCertificates(); err != nil {
				return nil, err
			}
		}
	}
	return c.marshalConfig(&p, nil)
}
