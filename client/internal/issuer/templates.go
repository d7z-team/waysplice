package issuer

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"gopkg.d7z.net/waysplice/client/internal/i18n"
	"gopkg.d7z.net/waysplice/client/internal/workspace"
	"gopkg.d7z.net/waysplice/service"
)

const InitialNodeYAML = "interface: {mode: vpn}\ntransport: {listen: {automatic: true}}\n"

func (v *Vault) validateTemplates() error {
	for _, a := range v.CAs {
		if a.Role != Cluster {
			continue
		}
		plan := a.Plan()
		for name, data := range a.Templates {
			if _, err := service.InspectClusterTemplate(data, plan); err != nil {
				return fmt.Errorf("%s/templates/%s.yml: %w", a.Directory, name, err)
			}
		}
	}
	return nil
}

func (a Authority) DefaultConfig() []byte {
	return a.Templates[a.DefaultTemplate]
}

func (a *Authority) SetDefaultTemplate(name string) error {
	if _, err := service.InspectClusterTemplate(a.Templates[name], a.Plan()); err != nil {
		return err
	}
	// A missing file is visible only while it is the default being repaired.
	if a.DefaultConfig() == nil {
		a.Templates = maps.Clone(a.Templates)
		delete(a.Templates, a.DefaultTemplate)
	}
	a.DefaultTemplate = name
	return nil
}

func (a Authority) checkTemplateNames() error {
	if _, ok := a.Templates[a.DefaultTemplate]; !ok {
		return fmt.Errorf("default_template: missing %q", a.DefaultTemplate)
	}
	seen := make(map[string]bool, len(a.Templates))
	for name := range a.Templates {
		key := strings.ToLower(name)
		if !workspace.ValidComponent(name) || !workspace.ValidComponent(name+".yml") || seen[key] {
			return fmt.Errorf("templates: invalid or duplicate name %q", name)
		}
		seen[key] = true
	}
	return nil
}

// Template edits replace the map so an open editor keeps its original snapshot.
func (a *Authority) SetTemplate(name string, data []byte) error {
	if a.Role != Cluster {
		return errors.New("cluster CA required")
	}
	if _, err := service.InspectClusterTemplate(data, a.Plan()); err != nil {
		return err
	}
	next := *a
	if len(a.Templates) == 0 {
		next.Templates = make(map[string][]byte)
		next.DefaultTemplate = name
	} else {
		next.Templates = maps.Clone(a.Templates)
	}
	next.Templates[name] = slices.Clone(data)
	if err := next.checkTemplateNames(); err != nil {
		return err
	}
	*a = next
	return nil
}

// MoveTemplate deletes the source when the destination is empty.
func (a *Authority) MoveTemplate(old, name string) error {
	data, ok := a.Templates[old]
	if !ok {
		return i18n.Problem{Code: "workspace.changed"}
	}
	if _, exists := a.Templates[name]; exists {
		return i18n.Problem{Code: "error.duplicate"}
	}
	next := *a
	next.Templates = maps.Clone(a.Templates)
	delete(next.Templates, old)
	if name != "" {
		next.Templates[name] = data
		if old == a.DefaultTemplate {
			next.DefaultTemplate = name
		}
	} else if old == a.DefaultTemplate {
		return i18n.Problem{Code: "template.keepDefault"}
	}
	if err := next.checkTemplateNames(); err != nil {
		return err
	}
	*a = next
	return nil
}
