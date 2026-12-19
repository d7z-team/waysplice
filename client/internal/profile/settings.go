package profile

import (
	"bytes"
	"context"
	"maps"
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

// DNS belongs to this device and is never read from a deployment archive.
type DNS struct {
	Servers []string
	Search  []string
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

func SamePaths(a, b waysplice.PathPolicy) bool {
	return a.Default == b.Default && maps.Equal(a.Peers, b.Peers)
}

// ChangeTo reports how a running network must apply the draft's effective settings.
func (r Record) ChangeTo(next Record) Change {
	if len(r.Info.StartupChanges(next.Info)) != 0 {
		return Reconnect
	}
	change := SaveOnly
	if !bytes.Equal(r.Profile.Node, next.Profile.Node) || !bytes.Equal(r.Profile.Grant, next.Profile.Grant) {
		change = ReplaceCertificates
	}
	for _, category := range categories {
		if !r.differs(category, &next) {
			continue
		}
		switch category {
		case Forwards:
			if next.Profile.Mode == service.ModeForward {
				return Reconnect
			}
		case Paths:
			if change != SaveOnly {
				return Reconnect
			}
			change = ApplyPaths
		case Firewall:
			if change != SaveOnly || next.Filter() == nil {
				return Reconnect
			}
			change = ApplyFirewall
		default:
			return Reconnect
		}
	}
	if next.Profile.Mode == service.ModeVPN && !r.DNS.equal(next.DNS) {
		return Reconnect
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
		(a.PathPolicy == nil) != (b.PathPolicy == nil) || !SamePaths(r.Paths(), next.Paths())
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
		return !sets.Equal(r.Entrypoints(), next.Entrypoints())
	case Routes:
		return !sets.Equal(r.Imports(), next.Imports())
	case Paths:
		return !SamePaths(r.Paths(), next.Paths())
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

// JSON null would turn an explicitly cleared list into an inherited value.
func (r Record) portableProfile() service.Profile {
	p := r.Profile
	if p.Entrypoints != nil && *p.Entrypoints == nil {
		p.Entrypoints = &[]string{}
	}
	if p.Imports != nil && *p.Imports == nil {
		p.Imports = &waysplice.ImportedRoutes{}
	}
	return p
}

// Deployment excludes dormant forwarding targets from the privileged channel.
func (r Record) Deployment() *service.Profile {
	p := r.portableProfile()
	if p.Mode == service.ModeVPN {
		p.Forwards = nil
	}
	if p.DisableFirewall {
		p.Firewall = nil
	}
	return &p
}

func (r *Record) Inspect(ctx context.Context) error {
	if err := r.Deployment().CheckArchiveSize(); err != nil {
		return err
	}
	fresh := r.Base.Mode == ""
	if fresh {
		p := r.Profile
		base, err := service.InspectProfile(ctx, &service.Profile{Config: p.Config, Root: p.Root, Node: p.Node, Grant: p.Grant, Key: p.Key})
		if err != nil {
			return err
		}
		r.Base = base
		if p.Mode == "" {
			r.Restore(Mode)
			r.Restore(Forwards)
		}
	}
	p, info := r.Profile, r.Base
	if !fresh || p.Mode != info.Mode || !slices.Equal(p.Forwards, info.Forwards) || p.Entrypoints != nil || p.Imports != nil ||
		p.PathPolicy != nil || p.Firewall != nil || p.DisableFirewall {
		var err error
		info, err = service.InspectProfile(ctx, r.Deployment())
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
	r.Info, r.DNS = info, dns
	return nil
}
