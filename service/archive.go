package service

import (
	"archive/zip"
	"bytes"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"slices"
	"strings"

	"gopkg.d7z.net/waysplice/firewall"
	"gopkg.d7z.net/waysplice/internal/limits"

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

type profileFile struct {
	name string
	data *[]byte
}

func (p *Profile) files() []profileFile {
	return []profileFile{
		{profileConfig, &p.Config},
		{profileRoot, &p.Root},
		{profileNode, &p.Node},
		{profileGrant, &p.Grant},
		{profileKey, &p.Key},
	}
}

func (p *Profile) size() int {
	return len(p.Config) + len(p.Node) + len(p.Grant) + len(p.Root) + len(p.Key)
}

// MissingFile returns the first file needed to complete the deployment, or an empty string.
func (p *Profile) MissingFile() string {
	for _, f := range p.files() {
		if len(*f.data) == 0 {
			return f.name
		}
	}
	return ""
}

// ReadProfile accepts complete or partial ZIP archives. Standalone YAML sets
// only Profile.Config, with the standalone mode and listener defaults made explicit.
// Complete the profile before validation. Encrypted keys remain encrypted.
func ReadProfile(in io.Reader) (*Profile, error) {
	raw, err := limits.Profile.Read(in)
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	if !bytes.HasPrefix(raw, []byte("PK\x03\x04")) {
		c, err := decodeSettings(profileConfig, bytes.NewReader(raw), nil)
		if err != nil {
			return nil, err
		}
		if c.Transport.Listen == nil {
			c.Transport.Listen = udpListeners(defaultUDPPort)
		}
		cfg, err := c.marshalConfig(nil)
		if err != nil {
			return nil, err
		}
		return &Profile{Config: cfg}, nil
	}
	archive, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return nil, err
	}
	p := new(Profile)
	files := p.files()
	total := 0
	if len(archive.File) > len(files)+1 {
		return nil, fmt.Errorf("too many files in deployment: %w", zip.ErrFormat)
	}
	var directory bool
	for _, f := range archive.File {
		if f.Name == "pki/" && f.FileInfo().IsDir() && !directory {
			directory = true
			continue
		}
		i := slices.IndexFunc(files, func(item profileFile) bool { return item.name == f.Name })
		if i < 0 || *files[i].data != nil || !f.Mode().IsRegular() || f.UncompressedSize64 == 0 {
			return nil, &fs.PathError{Op: "read deployment", Path: f.Name, Err: zip.ErrFormat}
		}
		data, err := limits.Profile.ReadEntry(f, total)
		if err != nil {
			return nil, err
		}
		total += len(data)
		*files[i].data = data
	}
	return p, nil
}

func (c *settings) marshalConfig(p *Profile) ([]byte, error) {
	if p != nil && p.PathPolicy != nil {
		policy := p.PathPolicy
		c.PathPolicy = pathSettings{Default: policy.Default.String(), Peers: make(map[string]string, len(policy.Peers))}
		for ip, mode := range policy.Peers {
			c.PathPolicy.Peers[ip.String()] = mode.String()
		}
	}
	if _, err := c.PathPolicy.parse(); err != nil {
		return nil, fmt.Errorf("path_policy: %w", err)
	}
	filter, err := p.firewall(c)
	if err != nil {
		return nil, err
	}
	type rule struct {
		Proto, Port, Peer, Groups, CIDR string `yaml:",omitempty"`
		LocalCIDR                       string `yaml:"local_cidr,omitempty"`
	}
	type rules struct {
		Inbound, Outbound []rule `yaml:",omitempty"`
	}
	out := struct {
		nodeFields `yaml:",inline"`
		Firewall   *rules `yaml:",omitempty"`
	}{nodeFields: c.nodeFields}
	if filter != nil {
		// Validate before joining group names so a malformed selector cannot
		// change meaning when another host reads the exported file.
		if _, err := firewall.Compile(filter); err != nil {
			return nil, err
		}
		encode := func(src []firewall.Rule) []rule {
			dst := make([]rule, len(src))
			for i, r := range src {
				dst[i] = rule{Proto: r.Proto, Port: r.Port, Peer: r.Peer, Groups: strings.Join(r.Groups, ","), CIDR: r.CIDR, LocalCIDR: r.LocalCIDR}
			}
			return dst
		}
		out.Firewall = &rules{Inbound: encode(filter.Inbound), Outbound: encode(filter.Outbound)}
	}
	data, err := yaml.Marshal(out)
	if err != nil {
		return nil, err
	}
	if err := limits.Profile.Check(len(data)); err != nil {
		return nil, err
	}
	return data, nil
}

// ExportYAML returns the effective node configuration for run with separate credentials.
func (p Profile) ExportYAML() ([]byte, error) {
	return p.exportConfig(true, nil)
}

// TemplateOptions sets the enabled subset of a member's grant. A nil UDPPort
// retains the original listeners. Zero restores automatic UDP listeners.
type TemplateOptions struct {
	UDPPort    *uint16
	Advertise  []netip.Prefix
	AnycastIPs []netip.Addr
}

// ExportTemplate returns node.yml with portable defaults for a client deployment.
func (p Profile) ExportTemplate(options *TemplateOptions) ([]byte, error) {
	return p.exportConfig(false, options)
}

func (p *Profile) exportConfig(standalone bool, options *TemplateOptions) ([]byte, error) {
	c, err := decodeSettings(profileConfig, bytes.NewReader(p.Config), p)
	if err != nil {
		return nil, err
	}
	c.PKI = credentialFiles{}
	if options != nil {
		c.Routes.Advertise, c.AnycastIPs = options.Advertise, options.AnycastIPs
		if port := options.UDPPort; port != nil {
			c.Transport.Listen = nil
			if *port != 0 {
				c.Transport.Listen = udpListeners(*port)
			}
		}
	}
	if standalone && c.Transport.Listen == nil {
		c.Transport.Listen = udpListeners(0)
	}
	return c.marshalConfig(p)
}

// CheckArchiveSize verifies the original files and the deployment with local overrides.
func (p Profile) CheckArchiveSize() error {
	if err := limits.Profile.Check(p.size()); err != nil {
		return err
	}
	config, err := p.exportConfig(false, nil)
	if err != nil {
		return err
	}
	p.Config = config
	if missing := p.MissingFile(); missing != "" {
		return fmt.Errorf("missing %s", missing)
	}
	return p.checkZIPSize()
}

// With at most five fixed names, half the budget leaves ample space for ZIP
// headers and DEFLATE expansion. Measure the actual archive near the limit.
func (p Profile) checkZIPSize() error {
	if p.size() <= limits.Profile.Max/2 {
		return nil
	}
	data, err := p.writeArchive()
	clear(data)
	return err
}

// ExportArchive returns a portable deployment preserving the node key as supplied.
func (p Profile) ExportArchive() ([]byte, error) {
	config, err := p.exportConfig(false, nil)
	if err != nil {
		return nil, err
	}
	p.Config = config
	if len(p.Key) == 0 {
		return nil, fmt.Errorf("missing %s", profileKey)
	}
	return p.writeArchive()
}

func (p Profile) writeArchive() ([]byte, error) {
	files := map[string][]byte{profileConfig: p.Config, profileRoot: p.Root, profileNode: p.Node, profileGrant: p.Grant}
	if len(p.Key) > 0 {
		files[profileKey] = p.Key
	}
	return limits.Profile.WriteZIP(files)
}

// ExportSigned omits the private key. Leave Config and Root empty to export
// only the two certificate chains for a same-key replacement.
func (p Profile) ExportSigned() ([]byte, error) {
	if len(p.Config) == 0 && len(p.Root) == 0 {
		return limits.Profile.WriteZIP(map[string][]byte{profileNode: p.Node, profileGrant: p.Grant})
	}
	p.Key = nil
	return p.writeArchive()
}
