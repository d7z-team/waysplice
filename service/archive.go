package service

import (
	"archive/zip"
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"slices"
	"strings"

	"gopkg.d7z.net/waysplice/firewall"

	"go.yaml.in/yaml/v3"
)

const (
	archiveLimit  = 2 << 20
	profileConfig = "node.yml"
	profileRoot   = "pki/root.pem"
	profileNode   = "pki/node.pem"
	profileGrant  = "pki/grant.pem"
	profileKey    = "pki/node.key"
)

// ErrProfileTooLarge indicates that a portable deployment exceeds the 2 MiB limit.
var ErrProfileTooLarge = errors.New("deployment exceeds 2 MiB")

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
// Supply any missing files before calling InspectProfile.
func ReadProfile(in io.Reader) (*Profile, error) {
	raw, err := io.ReadAll(io.LimitReader(in, archiveLimit+1))
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	if len(raw) > archiveLimit {
		return nil, ErrProfileTooLarge
	}
	if !bytes.HasPrefix(raw, []byte("PK\x03\x04")) {
		c, err := decodeSettings(profileConfig, bytes.NewReader(raw), nil)
		if err != nil {
			return nil, err
		}
		// A standalone file uses run's defaults, including when imported by the app.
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
	remaining := int64(archiveLimit)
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
		if f.UncompressedSize64 > uint64(remaining) {
			return nil, ErrProfileTooLarge
		}
		r, err := f.Open()
		if err != nil {
			return nil, err
		}
		data, err := io.ReadAll(io.LimitReader(r, remaining+1))
		_ = r.Close()
		if err != nil {
			return nil, err
		}
		remaining -= int64(len(data))
		if remaining < 0 {
			return nil, ErrProfileTooLarge
		}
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
	if len(data) > archiveLimit {
		return nil, ErrProfileTooLarge
	}
	return data, err
}

// ExportYAML returns the effective node configuration for run with separate credentials.
func (p Profile) ExportYAML() ([]byte, error) {
	return p.exportConfig(true)
}

func (p *Profile) exportConfig(standalone bool) ([]byte, error) {
	c, err := decodeSettings(profileConfig, bytes.NewReader(p.Config), p)
	if err != nil {
		return nil, err
	}
	c.PKI = credentialFiles{}
	if standalone && c.Transport.Listen == nil {
		c.Transport.Listen = udpListeners(0)
	}
	return c.marshalConfig(p)
}

// ExportArchive returns a portable deployment including its plaintext node key.
func (p Profile) ExportArchive() ([]byte, error) {
	config, err := p.exportConfig(false)
	if err != nil {
		return nil, err
	}
	p.Config = config
	var buf bytes.Buffer
	archive := zip.NewWriter(&buf)
	remaining := archiveLimit
	for _, f := range p.files() {
		if len(*f.data) == 0 {
			return nil, fmt.Errorf("missing %s", f.name)
		}
		remaining -= len(*f.data)
		if remaining < 0 {
			return nil, ErrProfileTooLarge
		}
		header := &zip.FileHeader{Name: f.name, Method: zip.Deflate}
		header.SetMode(0o600)
		w, err := archive.CreateHeader(header)
		if err != nil {
			return nil, err
		}
		if _, err = w.Write(*f.data); err != nil {
			return nil, err
		}
	}
	if err = archive.Close(); err != nil {
		return nil, err
	}
	if buf.Len() > archiveLimit {
		return nil, ErrProfileTooLarge
	}
	return buf.Bytes(), nil
}
