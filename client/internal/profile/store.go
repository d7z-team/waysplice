package profile

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/client/internal/i18n"
	"gopkg.d7z.net/waysplice/client/internal/workspace"
	"gopkg.d7z.net/waysplice/firewall"
	"gopkg.d7z.net/waysplice/internal/policyyaml"
	"gopkg.d7z.net/waysplice/pki"
	"gopkg.d7z.net/waysplice/service"

	"go.yaml.in/yaml/v3"
)

type Store struct{ Dir string }

// Decode policies as raw YAML to distinguish omitted fields from explicit nulls.
type settings[Paths, Filter any] struct {
	Name      string
	DNS       DNS `yaml:",omitempty"`
	Overrides struct {
		service.NodeOverrides `yaml:",inline"`
		Mode                  string                    `yaml:",omitempty"`
		Forwards              *[]service.ForwardRule    `yaml:",omitempty"`
		Entrypoints           *[]string                 `yaml:",omitempty"`
		Imports               *waysplice.ImportedRoutes `yaml:",omitempty"`
		PathPolicy            Paths                     `yaml:"path_policy,omitempty"`
		Firewall              Filter                    `yaml:",omitempty"`
		DisableFirewall       bool                      `yaml:"disable_firewall,omitempty"`
	} `yaml:",omitempty"`
}

func (s Store) Save(record *Record) error {
	r := *record
	r.Name = strings.TrimSpace(r.Name)
	if !workspace.ValidDisplayName(r.Name) {
		return i18n.Problem{Code: "error.name"}
	}
	p := &r.Profile
	files := workspace.Files{"pki/node.key": p.Key}
	cfg := settings[*policyyaml.PathPolicy, *firewall.Config]{Name: r.Name}
	if len(r.CSR) > 0 {
		files["pki/node.csr"] = r.CSR
	} else {
		if _, err := r.checkedDeployment(); err != nil {
			return err
		}
		files["node.yml"] = p.Config
		files["pki/root.pem"] = p.Root
		files["pki/node.pem"] = p.Node
		files["pki/grant.pem"] = p.Grant
		cfg.DNS = r.DNS
		o := &cfg.Overrides
		o.NodeOverrides = p.Overrides
		if p.Mode != r.Base.Mode {
			o.Mode = p.Mode
		}
		if !slices.Equal(p.Forwards, r.Base.Forwards) {
			o.Forwards = &p.Forwards
		}
		if !slices.Equal(r.Entrypoints(), r.Base.Entrypoints) {
			o.Entrypoints = p.Entrypoints
		}
		if !slices.Equal(r.Imports(), r.Base.Imports) {
			o.Imports = p.Imports
		}
		if !r.Paths().Equal(r.Base.PathPolicy) {
			o.PathPolicy = (*policyyaml.PathPolicy)(p.PathPolicy)
		}
		if p.Firewall != nil && (p.DisableFirewall || !p.Firewall.Equal(r.Base.Firewall)) {
			o.Firewall = p.Firewall
		}
		o.DisableFirewall = p.DisableFirewall
	}
	data, err := yaml.Marshal(cfg)
	if err != nil {
		return err
	}
	files["client.yml"] = data
	if err := s.write(&r, files); err != nil {
		return err
	}
	*record = r
	return nil
}

func ReadNetwork(ctx context.Context, id string, files workspace.Files) (Record, error) {
	r := Record{ID: id, CSR: files["pki/node.csr"], revision: files.Digest()}
	var cfg settings[yaml.Node, yaml.Node]
	if r.CSR != nil {
		if len(files) != 3 {
			return r, i18n.Problem{Code: "error.request"}
		}
		var request struct{ Name string }
		if err := workspace.Decode(files["client.yml"], &request); err != nil {
			return r, err
		}
		cfg.Name = request.Name
	} else if err := workspace.Decode(files["client.yml"], &cfg); err != nil {
		return r, err
	}
	cfg.Name = strings.TrimSpace(cfg.Name)
	if !workspace.ValidComponent(id) || !workspace.ValidDisplayName(cfg.Name) {
		return r, i18n.Problem{Code: "error.identity"}
	}
	r.Name, r.DNS = cfg.Name, cfg.DNS
	key := files["pki/node.key"]
	if len(key) == 0 {
		return r, i18n.Problem{Code: "error.missing", Value: "pki/node.key"}
	}
	if r.CSR != nil {
		r.Profile.Key = key
		csr, err := pki.ParseCSR(r.CSR)
		if err != nil {
			return r, err
		}
		if r.Locked() {
			return r, pki.ValidateEncryptedKeyPEM(key)
		}
		signer, err := pki.ParseKeyPEM(key, "")
		if err != nil {
			return r, err
		}
		pub, err := x509.MarshalPKIXPublicKey(signer.Public())
		if err != nil || !bytes.Equal(pub, csr.RawSubjectPublicKeyInfo) {
			return r, i18n.Problem{Code: "error.keyMismatch"}
		}
		return r, nil
	}
	o := &cfg.Overrides
	r.Profile = service.Profile{
		Config: files["node.yml"], Key: key, Root: files["pki/root.pem"],
		Node: files["pki/node.pem"], Grant: files["pki/grant.pem"],
		Overrides: o.NodeOverrides, Mode: o.Mode, Entrypoints: o.Entrypoints, Imports: o.Imports,
		DisableFirewall: o.DisableFirewall,
	}
	if name := r.Profile.MissingFile(); name != "" {
		return r, i18n.Problem{Code: "error.missing", Value: name}
	}
	if len(files) != 6 {
		return r, errors.New("unexpected network files")
	}
	if o.Forwards != nil {
		r.Profile.Forwards = *o.Forwards
	}
	if !o.PathPolicy.IsZero() {
		policy, err := policyyaml.DecodePaths(o.PathPolicy)
		if err != nil {
			return r, fmt.Errorf("path_policy: %w", err)
		}
		r.Profile.PathPolicy = &policy
	}
	filter, err := policyyaml.DecodeFirewall(o.Firewall, policyyaml.GroupList)
	if err != nil {
		return r, err
	}
	r.Profile.Firewall = filter
	err = r.inspect(ctx, o.Forwards == nil)
	return r, err
}

func (s Store) Delete(r Record) error { return s.write(&r, nil) }

func (s Store) write(r *Record, files workspace.Files) error {
	return workspace.WithLock(s.Dir, func() error {
		dir := filepath.Join(s.Dir, "networks")
		id := r.ID
		if id == "" && files != nil {
			entries, err := os.ReadDir(dir)
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			used := map[string]bool{}
			for _, e := range entries {
				used[strings.ToLower(e.Name())] = true
			}
			id = workspace.Unique(r.Name, used)
		}
		if !workspace.ValidComponent(id) {
			return i18n.Problem{Code: "error.id"}
		}
		old, err := workspace.Read(filepath.Join(dir, id))
		if err != nil {
			return err
		}
		if r.revision != old.Digest() {
			return i18n.Problem{Code: "workspace.changed"}
		}
		before, after := workspace.Files{}, workspace.Files{}
		before.Add("networks/"+id, old)
		after.Add("networks/"+id, files)
		if err = workspace.Commit(s.Dir, before, after); err != nil {
			return err
		}
		r.ID, r.revision = id, files.Digest()
		return nil
	})
}

func (s Store) Load(ctx context.Context) ([]Record, error) {
	var records []Record
	err := workspace.WithLock(s.Dir, func() error {
		dir := filepath.Join(s.Dir, "networks")
		entries, err := os.ReadDir(dir)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		var issues []error
		seen := map[string]bool{}
		for _, entry := range entries {
			id := entry.Name()
			files, err := workspace.Read(filepath.Join(dir, id))
			var rec Record
			if err == nil {
				rec, err = ReadNetwork(ctx, id, files)
			}
			name := strings.ToLower(id)
			if seen[name] {
				err = i18n.Problem{Code: "error.duplicate"}
			}
			seen[name] = true
			if err != nil {
				issues = append(issues, fmt.Errorf("%s: %w", id, err))
				continue
			}
			records = append(records, rec)
		}
		return errors.Join(issues...)
	})
	return records, err
}
