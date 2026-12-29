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

type NetworkMetadata struct {
	Name  string
	Group string `yaml:",omitempty"`
}

// Decode policies as raw YAML to distinguish omitted fields from explicit nulls.
type settings[Paths, Filter any] struct {
	NetworkMetadata `yaml:",inline"`
	DNS             DNS `yaml:",omitempty"`
	Overrides       struct {
		service.NodeOverrides `yaml:",inline"`
		Mode                  string                    `yaml:",omitempty"`
		Forwards              *[]service.ForwardRule    `yaml:",omitempty"`
		Entrypoints           *[]string                 `yaml:",omitempty"`
		Imports               *waysplice.ImportedRoutes `yaml:",omitempty"`
		PathPolicy            Paths                     `yaml:"path_policy,omitempty"`
		Firewall              Filter                    `yaml:",omitempty"`
	} `yaml:",omitempty"`
}

func (r *Record) files() (workspace.Files, error) {
	r.Name = strings.TrimSpace(r.Name)
	r.Group = strings.TrimSpace(r.Group)
	if !workspace.ValidDisplayName(r.Name) || r.Group != "" && !workspace.ValidDisplayName(r.Group) {
		return nil, i18n.Problem{Code: "error.name"}
	}
	p := &r.Profile
	files := workspace.Files{"pki/node.key": p.Key}
	cfg := settings[*policyyaml.PathPolicy, *firewall.Config]{NetworkMetadata: NetworkMetadata{Name: r.Name, Group: r.Group}}
	if len(r.CSR) > 0 {
		files["pki/node.csr"] = r.CSR
	} else {
		if _, err := r.checkedDeployment(); err != nil {
			return nil, err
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
		if !r.Firewall().Equal(r.Base.Firewall) {
			o.Firewall = p.Firewall
		}
	}
	data, err := yaml.Marshal(cfg)
	if err != nil {
		return nil, err
	}
	files["client.yml"] = data
	return files, nil
}

func ReadNetwork(ctx context.Context, id string, files workspace.Files) (Record, error) {
	r := Record{ID: id, CSR: files["pki/node.csr"], revision: files.Digest()}
	var cfg settings[yaml.Node, yaml.Node]
	if r.CSR != nil {
		if len(files) != 3 {
			return r, i18n.Problem{Code: "error.request"}
		}
		if err := workspace.Decode(files["client.yml"], &cfg.NetworkMetadata); err != nil {
			return r, err
		}
	} else if err := workspace.Decode(files["client.yml"], &cfg); err != nil {
		return r, err
	}
	cfg.Name = strings.TrimSpace(cfg.Name)
	cfg.Group = strings.TrimSpace(cfg.Group)
	if !workspace.ValidComponent(id) || !workspace.ValidDisplayName(cfg.Name) || cfg.Group != "" && !workspace.ValidDisplayName(cfg.Group) {
		return r, i18n.Problem{Code: "error.identity"}
	}
	r.Name, r.Group, r.DNS = cfg.Name, cfg.Group, cfg.DNS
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
	if !o.Firewall.IsZero() {
		policy, err := policyyaml.DecodeFirewall(o.Firewall)
		if err != nil {
			return r, err
		}
		r.Profile.Firewall = &policy
	}
	err := r.inspect(ctx, o.Forwards == nil)
	return r, err
}

func (s Store) Save(r *Record) error {
	next := *r
	files, err := next.files()
	if err != nil {
		return err
	}
	if err = s.write(&next, files); err != nil {
		return err
	}
	*r = next
	return nil
}

// SetGroup changes only client.yml, so regrouping does not re-export keys or
// turn a local setting into part of the deployment.
func (s Store) SetGroup(records []Record, group string) ([]Record, error) {
	group = strings.TrimSpace(group)
	if group != "" && !workspace.ValidDisplayName(group) {
		return nil, i18n.Problem{Code: "error.name"}
	}
	next := slices.Clone(records)
	err := workspace.WithLock(s.Dir, func() error {
		before, after := workspace.Files{}, workspace.Files{}
		for i, r := range next {
			files, err := s.currentFiles(r)
			if err != nil {
				return err
			}
			before.Add("networks/"+r.ID, files)
			var cfg struct {
				NetworkMetadata `yaml:",inline"`
				DNS             yaml.Node `yaml:",omitempty"`
				Overrides       yaml.Node `yaml:",omitempty"`
			}
			if err = workspace.Decode(files["client.yml"], &cfg); err != nil {
				return err
			}
			cfg.Group = group
			files["client.yml"], err = yaml.Marshal(cfg)
			if err != nil {
				return err
			}
			after.Add("networks/"+r.ID, files)
			next[i].Group = group
			next[i].revision = files.Digest()
		}
		return workspace.Commit(s.Dir, before, after)
	})
	if err != nil {
		return nil, err
	}
	return next, nil
}

func (s Store) currentFiles(r Record) (workspace.Files, error) {
	if !workspace.ValidComponent(r.ID) {
		return nil, i18n.Problem{Code: "error.id"}
	}
	files, err := workspace.Read(filepath.Join(s.Dir, "networks", r.ID))
	if err != nil {
		return nil, err
	}
	if r.revision != files.Digest() {
		return nil, i18n.Problem{Code: "workspace.changed"}
	}
	return files, nil
}

func (s Store) Delete(r Record) error { return s.write(&r, nil) }

func (s Store) write(r *Record, files workspace.Files) error {
	return workspace.WithLock(s.Dir, func() error {
		if r.ID == "" && files != nil {
			entries, err := os.ReadDir(filepath.Join(s.Dir, "networks"))
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			used := map[string]bool{}
			for _, e := range entries {
				used[strings.ToLower(e.Name())] = true
			}
			r.ID = workspace.Unique(r.Name, used)
		}
		old, err := s.currentFiles(*r)
		if err != nil {
			return err
		}
		before, after := workspace.Files{}, workspace.Files{}
		before.Add("networks/"+r.ID, old)
		after.Add("networks/"+r.ID, files)
		if err := workspace.Commit(s.Dir, before, after); err != nil {
			return err
		}
		r.revision = files.Digest()
		return nil
	})
}

func (s Store) Load(ctx context.Context) ([]Record, error) {
	return s.load(ctx, false)
}

func (s Store) LoadRequests(ctx context.Context) ([]Record, error) {
	return s.load(ctx, true)
}

func (s Store) load(ctx context.Context, pendingOnly bool) ([]Record, error) {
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
			if pendingOnly {
				if _, err := os.Lstat(filepath.Join(dir, id, "pki", "node.csr")); errors.Is(err, os.ErrNotExist) {
					continue
				}
			}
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
