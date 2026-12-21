package service

import (
	"bytes"
	"cmp"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/internal/keyfile"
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
		Credentials *struct{ PKI credentialSources } `yaml:",inline"`
		Node        *settings                        `yaml:",inline"`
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
		c = &settings{credentialsOnly: doc.Credentials != nil}
	}
	if doc.Credentials != nil {
		c.pki = doc.Credentials.PKI
		if path == "" && c.pki == (credentialSources{}) {
			return nil, errors.New("pki: expected inline certificates")
		}
	}
	c.path = path
	c.Interface.Mode = cmp.Or(c.Interface.Mode, "netstack")
	if err := c.Transport.Listen.validate(); err != nil {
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
	p.Config, err = c.marshalConfig(p, credentialSources{})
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
	if err := set.readChains(p); err != nil {
		return nil, err
	}
	if set.root == nil {
		return nil, errors.New("missing pki.root_ca")
	}
	if err := set.checkClusterCA(); err != nil {
		return nil, err
	}
	if includeKey {
		if keyfile.Encrypted(p.Key) {
			if err := pki.ValidateEncryptedKeyPEM(p.Key); err != nil {
				return nil, fmt.Errorf("pki.key: %w", err)
			}
		} else if err := set.loadKey(p.Key, nil); err != nil {
			return nil, err
		}
	}
	for i, value := range c.Trust.DenyCertificates {
		cert, err := c.deniedCertificate(i, value)
		if err != nil {
			return nil, err
		}
		c.Trust.DenyCertificates[i] = string(pki.EncodeCertificatesPEM([]*x509.Certificate{cert}))
	}
	return c.marshalConfig(nil, p.inlinePEM())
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

func (c *settings) marshalConfig(p *Profile, credentials credentialSources) ([]byte, error) {
	paths, err := p.pathPolicy(c)
	if err != nil {
		return nil, fmt.Errorf("path_policy: %w", err)
	}
	filter, err := p.firewall(c)
	if err != nil {
		return nil, err
	}
	data, err := yaml.Marshal(struct {
		PKI        credentialSources `yaml:",omitempty"`
		nodeFields `yaml:",inline"`
		PathPolicy policyyaml.PathPolicy    `yaml:"path_policy,omitempty"`
		Firewall   *policyyaml.NodeFirewall `yaml:",omitempty"`
	}{
		PKI:        credentials,
		nodeFields: c.nodeFields,
		PathPolicy: policyyaml.PathPolicy(paths),
		Firewall:   (*policyyaml.NodeFirewall)(filter),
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
	var set deploymentCredentials
	if err := set.readChains(&p); err != nil {
		return nil, err
	}
	if len(p.Config) == 0 {
		return (&settings{}).marshalConfig(nil, p.inlinePEM())
	}
	if len(p.Root) == 0 {
		return nil, errors.New("missing pki.root_ca")
	}
	return p.marshalDeployment()
}

func (p *Profile) marshalDeployment() ([]byte, error) {
	c, err := p.effectiveSettings()
	if err != nil {
		return nil, err
	}
	return c.marshalConfig(p, p.inlinePEM())
}

// TemplateOptions replaces the advertised prefixes and anycast addresses,
// including when either slice is empty. A nil UDPPort preserves the listeners,
// zero selects automatic UDP, and a positive port selects UDP on both families.
// A non-nil DenyPeers replaces the combined deny list.
type TemplateOptions struct {
	UDPPort    *uint16
	Advertise  []netip.Prefix
	AnycastIPs []netip.Addr
	DenyPeers  *[]waysplice.PeerID
}

// ExportTemplate returns effective settings without credentials. Pass nil
// to preserve the profile's announcements, listeners and deny list.
func (p Profile) ExportTemplate(options *TemplateOptions) ([]byte, error) {
	c, err := p.effectiveSettings()
	if err != nil {
		return nil, err
	}
	if options != nil {
		c.Routes.Advertise, c.AnycastIPs = options.Advertise, options.AnycastIPs
		if options.DenyPeers != nil {
			c.Trust.DenyPeers = *options.DenyPeers
		}
		if port := options.UDPPort; port != nil {
			c.Transport.Listen = &ListenerConfig{Automatic: true}
			if *port != 0 {
				c.Transport.Listen = udpListeners(*port)
			}
		}
	}
	return c.marshalConfig(&p, credentialSources{})
}

// RestrictTemplate proposes a deployment for a narrower grant. The caller
// reviews the removed addresses and bindings before accepting the new YAML.
func RestrictTemplate(config []byte, member pki.Identity) ([]byte, []string, error) {
	p := Profile{Config: config}
	c, err := p.effectiveSettings()
	if err != nil {
		return nil, nil, err
	}
	var removed []string
	c.Routes.Advertise = slices.DeleteFunc(c.Routes.Advertise, func(prefix netip.Prefix) bool {
		if member.AllowsRoute(prefix) {
			return false
		}
		removed = append(removed, prefix.String())
		return true
	})
	var withdrawn []netip.Addr
	c.AnycastIPs = slices.DeleteFunc(c.AnycastIPs, func(ip netip.Addr) bool {
		if slices.Contains(member.AnycastIPs, ip) {
			return false
		}
		removed = append(removed, ip.String())
		withdrawn = append(withdrawn, ip)
		return true
	})
	c.Forwards = slices.DeleteFunc(c.Forwards, func(rule ForwardRule) bool {
		ap, err := netip.ParseAddrPort(rule.Listen)
		if err != nil || rule.Direction != ForwardMeshToHost || !slices.Contains(withdrawn, ap.Addr()) {
			return false
		}
		removed = append(removed, rule.Protocol+"://"+rule.Listen+" → "+rule.Target)
		return true
	})
	data, err := c.marshalConfig(&p, credentialSources{})
	return data, removed, err
}
