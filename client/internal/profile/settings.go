package profile

import (
	"bytes"
	"context"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/client/internal/i18n"
	"gopkg.d7z.net/waysplice/firewall"
	"gopkg.d7z.net/waysplice/internal/sets"
	"gopkg.d7z.net/waysplice/service"
)

// DNS is a client override and is excluded from single-node deployments.
type DNS struct {
	Servers []string
	Search  []string `yaml:",omitempty"`
}

var domainLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

func SearchDomain(raw string) (string, error) {
	name := strings.ToLower(strings.TrimSuffix(raw, "."))
	if len(name) > 253 || strings.Trim(name, "0123456789.") == "" {
		return "", i18n.Problem{Code: "error.domain", Value: raw}
	}
	for label := range strings.SplitSeq(name, ".") {
		if !domainLabel.MatchString(label) {
			return "", i18n.Problem{Code: "error.domain", Value: raw}
		}
	}

	return name, nil
}

func DNSServer(raw string, routes []netip.Prefix) (string, error) {
	ip, err := netip.ParseAddr(raw)
	if err != nil || !ip.IsGlobalUnicast() || ip.Is4In6() || ip.Zone() != "" {
		return "", i18n.Problem{Code: "error.dnsAddress", Value: raw}
	}
	if !slices.ContainsFunc(routes, func(p netip.Prefix) bool { return p.Contains(ip) }) {
		return "", i18n.Problem{Code: "error.dnsRoute", Value: ip.String()}
	}
	return ip.String(), nil
}

// Validate also runs in the privileged host against the actual interface routes.
func (d DNS) Validate(routes []netip.Prefix) (DNS, error) {
	if len(d.Search) > 0 && len(d.Servers) == 0 {
		return DNS{}, i18n.Problem{Code: "error.dnsRequired"}
	}
	normalize := func(values []string, parse func(string) (string, error)) ([]string, error) {
		var out []string
		seen := make(map[string]bool, len(values))
		for _, raw := range values {
			v, err := parse(raw)
			if err != nil {
				return nil, err
			}
			if !seen[v] {
				seen[v] = true
				out = append(out, v)
			}
		}
		return out, nil
	}
	servers, err := normalize(d.Servers, func(raw string) (string, error) { return DNSServer(raw, routes) })
	if err != nil {
		return DNS{}, err
	}
	search, err := normalize(d.Search, SearchDomain)
	if err != nil {
		return DNS{}, err
	}
	return DNS{Servers: servers, Search: search}, nil
}

func (d DNS) equal(other DNS) bool {
	return slices.Equal(d.Servers, other.Servers) && slices.Equal(d.Search, other.Search)
}

type Change uint8

const (
	SaveOnly Change = iota
	ApplyFirewall
	ApplyPaths
	ReplaceCertificates
	Reconnect
)

// ChangeTo reports how a running network must apply the draft's effective settings.
func (r Record) ChangeTo(next Record) Change {
	if len(r.Info.StartupChanges(next.Info)) != 0 || r.Profile.Mode != next.Profile.Mode ||
		!sets.Equal(r.Entrypoints(), next.Entrypoints()) || !sets.Equal(r.Imports(), next.Imports()) {
		return Reconnect
	}
	if next.Profile.Mode == service.ModeVPN && !r.DNS.equal(next.DNS) ||
		next.Profile.Mode == service.ModeForward && !slices.Equal(r.Profile.Forwards, next.Profile.Forwards) {
		return Reconnect
	}

	// The host can apply one live change at a time.
	change := SaveOnly
	if !bytes.Equal(r.Profile.Node, next.Profile.Node) || !bytes.Equal(r.Profile.Grant, next.Profile.Grant) {
		change = ReplaceCertificates
	}
	if !r.Paths().Equal(next.Paths()) {
		if change != SaveOnly {
			return Reconnect
		}
		change = ApplyPaths
	}
	if !r.Filter().Equal(next.Filter()) {
		if change != SaveOnly || next.Filter() == nil {
			return Reconnect
		}
		change = ApplyFirewall
	}
	return change
}

func (r Record) Entrypoints() []string {
	if v := r.Profile.Entrypoints; v != nil {
		return *v
	}
	return r.Base.Entrypoints
}

func (r Record) Imports() waysplice.ImportedRoutes {
	if v := r.Profile.Imports; v != nil {
		return *v
	}
	return r.Base.Imports
}

// FixedRoutes returns the member and VIP prefixes before the accepted routes.
func (r Record) FixedRoutes() []netip.Prefix {
	return r.Info.Routes[:len(r.Info.Routes)-len(r.Info.Imports)]
}

func (r *Record) InterfaceRoutes() []netip.Prefix {
	return slices.Concat(r.FixedRoutes(), r.Imports().Prefixes())
}

func (r Record) Paths() waysplice.PathPolicy {
	if v := r.Profile.PathPolicy; v != nil {
		return *v
	}
	return r.Base.PathPolicy
}

func (r Record) Filter() *firewall.Config {
	if r.Profile.DisableFirewall {
		return nil
	}
	if v := r.Profile.Firewall; v != nil {
		return v
	}
	return r.Base.Firewall
}

// Edited compares persisted choices, including overrides that are currently inactive.
func (r Record) Edited(next Record) bool {
	a, b := r.Profile, next.Profile
	return r.Name != next.Name || a.Mode != b.Mode || !r.DNS.equal(next.DNS) ||
		!bytes.Equal(a.Config, b.Config) || !bytes.Equal(a.Node, b.Node) || !bytes.Equal(a.Grant, b.Grant) ||
		!slices.Equal(a.Forwards, b.Forwards) || !a.Firewall.Equal(b.Firewall) || a.DisableFirewall != b.DisableFirewall ||
		(a.Entrypoints == nil) != (b.Entrypoints == nil) || !slices.Equal(r.Entrypoints(), next.Entrypoints()) ||
		(a.Imports == nil) != (b.Imports == nil) || !slices.Equal(r.Imports(), next.Imports()) ||
		(a.PathPolicy == nil) != (b.PathPolicy == nil) || !r.Paths().Equal(next.Paths())
}

type Category string

const (
	Mode        Category = "settings.mode"
	Forwards    Category = "network.forward"
	Entrypoints Category = "identity.peers"
	Routes      Category = "network.routes"
	Paths       Category = "lookup.pathPolicy"
	Firewall    Category = "network.firewall"
)

var categories = [...]Category{Mode, Forwards, Entrypoints, Routes, Paths, Firewall}

func (r *Record) differs(category Category, next *Record) bool {
	switch category {
	case Mode:
		return r.Profile.Mode != next.Profile.Mode
	case Forwards:
		return !slices.Equal(r.Profile.Forwards, next.Profile.Forwards)
	case Entrypoints:
		return !slices.Equal(r.Entrypoints(), next.Entrypoints())
	case Routes:
		return !slices.Equal(r.Imports(), next.Imports())
	case Paths:
		return !r.Paths().Equal(next.Paths())
	case Firewall:
		return !r.Filter().Equal(next.Filter())
	}
	return false
}

// Differences compares effective deployment settings, including inactive forwards.
func (r Record) Differences(next Record) []Category {
	var out []Category
	for _, category := range categories {
		if r.differs(category, &next) {
			out = append(out, category)
		}
	}
	return out
}

func (r Record) Imported() Record {
	for _, k := range categories {
		r.Restore(k)
	}
	r.Info = r.Base
	return r
}

func (r *Record) Restore(category Category) {
	switch category {
	case Mode:
		r.Profile.Mode = r.Base.Mode
	case Forwards:
		r.Profile.Forwards = slices.Clone(r.Base.Forwards)
	case Entrypoints:
		r.Profile.Entrypoints = nil
	case Routes:
		r.Profile.Imports = nil
	case Paths:
		r.Profile.PathPolicy = nil
	case Firewall:
		r.Profile.Firewall = nil
		r.Profile.DisableFirewall = false
	}
}

// Deployment excludes dormant settings from the privileged channel.
func (r Record) Deployment() *service.Profile {
	p := r.Profile
	// JSON null would turn an explicitly cleared list into an inherited value.
	if p.Entrypoints != nil && *p.Entrypoints == nil {
		p.Entrypoints = &[]string{}
	}
	if p.Imports != nil && *p.Imports == nil {
		p.Imports = &waysplice.ImportedRoutes{}
	}
	if p.Mode == service.ModeVPN {
		p.Forwards = nil
	}
	if p.DisableFirewall {
		p.Firewall = nil
	}
	return &p
}

// Inactive firewall rules are stored locally but omitted from the deployment.
func (r Record) checkedDeployment() (*service.Profile, error) {
	if r.Profile.DisableFirewall && r.Profile.Firewall != nil {
		if _, err := firewall.Compile(r.Profile.Firewall); err != nil {
			return nil, err
		}
	}
	p := r.Deployment()
	if err := p.CheckArchiveSize(); err != nil {
		return nil, err
	}
	return p, nil
}

func (r *Record) Inspect(ctx context.Context) error { return r.inspect(ctx, r.Profile.Mode == "") }

func (r *Record) inspect(ctx context.Context, inheritForwards bool) error {
	fresh := r.Base.Mode == ""
	if fresh {
		p := r.Profile
		base, err := inspectProfile(ctx, &service.Profile{Config: p.Config, Root: p.Root, Node: p.Node, Grant: p.Grant, Key: p.Key})
		if err != nil {
			return err
		}
		r.Base = base
		if p.Mode == "" {
			r.Restore(Mode)
		}
		if inheritForwards {
			r.Restore(Forwards)
		}
	}
	// Resolve the mode before excluding dormant forwarding rules from the archive.
	deployment, err := r.checkedDeployment()
	if err != nil {
		return err
	}
	p, info := r.Profile, r.Base
	if !fresh || p.Mode != info.Mode || !slices.Equal(p.Forwards, info.Forwards) || p.Entrypoints != nil || p.Imports != nil ||
		p.PathPolicy != nil || p.Firewall != nil || p.DisableFirewall {
		info, err = inspectProfile(ctx, deployment)
		if err != nil {
			return err
		}
		if info.Mode == service.ModeVPN {
			if err = info.ValidateForwards(p.Forwards); err != nil {
				return err
			}
		}
	}
	dns, err := r.DNS.Validate(info.Routes)
	if err != nil {
		return err
	}
	if p.Entrypoints != nil {
		if slices.Equal(info.Entrypoints, r.Base.Entrypoints) {
			r.Profile.Entrypoints = nil
		} else {
			r.Profile.Entrypoints = new(slices.Clone(info.Entrypoints))
		}
	}
	r.Info, r.DNS = info, dns
	return nil
}
