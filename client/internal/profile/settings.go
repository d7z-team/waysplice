package profile

import (
	"bytes"
	"context"
	"net/netip"
	"slices"
	"strings"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/client/internal/i18n"
	"gopkg.d7z.net/waysplice/firewall"
	"gopkg.d7z.net/waysplice/internal/packet"
	"gopkg.d7z.net/waysplice/internal/sets"
	"gopkg.d7z.net/waysplice/service"
)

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
	if r.Profile.Mode != next.Profile.Mode ||
		!sets.Equal(r.Entrypoints(), next.Entrypoints()) || !sets.Equal(r.Imports(), next.Imports()) {
		return Reconnect
	}
	if next.Profile.Mode == service.ModeVPN && !r.DNS.equal(next.DNS) ||
		next.Profile.Mode == service.ModeForward && !slices.Equal(r.Profile.Forwards, next.Profile.Forwards) {
		return Reconnect
	}

	a, b := r.Settings(), next.Settings()
	if !a.Delivery.Multicast && !b.Delivery.Multicast {
		a.Delivery.Groups, b.Delivery.Groups = nil, nil
	}
	if a.Publication.Hide && b.Publication.Hide {
		a.Publication.Endpoints, b.Publication.Endpoints = service.Endpoints{}, service.Endpoints{}
	}
	if !sets.Equal(a.DenyPeers, b.DenyPeers) {
		return Reconnect
	}
	for _, category := range nodeCategories {
		if nodeDiffers(category, &a, &b) {
			return Reconnect
		}
	}

	// The host can apply one live change at a time.
	change := SaveOnly
	if !samePEM(r.Profile.Node, next.Profile.Node) || !samePEM(r.Profile.Grant, next.Profile.Grant) {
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
	if !sets.Equal(a.Overrides.DenyPeers, b.Overrides.DenyPeers) {
		return true
	}
	before, after := r.categorySettings(), next.categorySettings()
	for _, category := range nodeCategories {
		if nodeDiffers(category, &before, &after) {
			return true
		}
	}
	return r.Name != next.Name || a.Mode != b.Mode || !r.DNS.equal(next.DNS) ||
		!bytes.Equal(a.Config, b.Config) || !bytes.Equal(a.Node, b.Node) || !bytes.Equal(a.Grant, b.Grant) ||
		!slices.Equal(a.Forwards, b.Forwards) || !a.Firewall.Equal(b.Firewall) || a.DisableFirewall != b.DisableFirewall ||
		(a.Entrypoints == nil) != (b.Entrypoints == nil) || !slices.Equal(r.Entrypoints(), next.Entrypoints()) ||
		(a.Imports == nil) != (b.Imports == nil) || !slices.Equal(r.Imports(), next.Imports()) ||
		(a.PathPolicy == nil) != (b.PathPolicy == nil) || !r.Paths().Equal(next.Paths())
}

type Category string

const (
	Mode          Category = "settings.mode"
	Forwards      Category = "network.forward"
	Entrypoints   Category = "identity.peers"
	Routes        Category = "network.routes"
	Paths         Category = "lookup.pathPolicy"
	Firewall      Category = "network.firewall"
	Listen        Category = "paths.listen"
	Publication   Category = "publish.title"
	Relay         Category = "relay.title"
	Announcements Category = "announce.title"
	Delivery      Category = "delivery.title"
	MTU           Category = "advanced.mtu"
	Timing        Category = "advanced.timing"
	Limits        Category = "advanced.limits"
	TLS           Category = "advanced.tls"
)

var (
	nodeCategories = []Category{Listen, Publication, Relay, Announcements, Delivery, MTU, Timing, Limits, TLS}
	categories     = slices.Concat([]Category{Mode, Forwards, Entrypoints, Routes, Paths, Firewall}, nodeCategories)
)

func (r Record) Settings() service.NodeSettings {
	return r.Base.Settings(r.Profile.Overrides)
}

// The local deny list is independent of the inherited list and has no restore category.
func (r Record) categorySettings() service.NodeSettings {
	o := r.Profile.Overrides
	o.DenyPeers = nil
	return r.Base.Settings(o)
}

func nodeDiffers(category Category, a, b *service.NodeSettings) bool {
	switch category {
	case Listen:
		return !a.Listen.Equal(&b.Listen)
	case Publication:
		return a.Publication.Hide != b.Publication.Hide || !a.Publication.SameAddresses(&b.Publication.Endpoints)
	case Relay:
		return a.Relay != b.Relay
	case Announcements:
		return !slices.Equal(a.Announcements.Prefixes, b.Announcements.Prefixes) || !slices.Equal(a.Announcements.AnycastIPs, b.Announcements.AnycastIPs)
	case Delivery:
		return a.Delivery.Broadcast != b.Delivery.Broadcast || a.Delivery.Multicast != b.Delivery.Multicast || !slices.Equal(a.Delivery.Groups, b.Delivery.Groups)
	case MTU:
		return a.MTU != b.MTU
	case Timing:
		return a.Timing != b.Timing
	case Limits:
		return a.Limits != b.Limits
	case TLS:
		return a.TLS.ALPN != b.TLS.ALPN || !slices.Equal(a.TLS.CurvePreferences, b.TLS.CurvePreferences)
	}
	return false
}

// Differences compares deployment choices, including inactive settings.
func (r Record) Differences(next Record) []Category {
	var out []Category
	add := func(key Category, changed bool) {
		if changed {
			out = append(out, key)
		}
	}
	add(Mode, r.Profile.Mode != next.Profile.Mode)
	add(Forwards, !slices.Equal(r.Profile.Forwards, next.Profile.Forwards))
	add(Entrypoints, !slices.Equal(r.Entrypoints(), next.Entrypoints()))
	add(Routes, !slices.Equal(r.Imports(), next.Imports()))
	add(Paths, !r.Paths().Equal(next.Paths()))
	add(Firewall, !r.Filter().Equal(next.Filter()))
	before, after := r.categorySettings(), next.categorySettings()
	for _, category := range nodeCategories {
		add(category, nodeDiffers(category, &before, &after))
	}
	return out
}

func (r Record) Imported() Record {
	for _, k := range categories {
		r.Restore(k)
	}
	r.Profile.Overrides.DenyPeers = nil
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
	case Listen:
		r.Profile.Overrides.Listen = nil
	case Publication:
		r.Profile.Overrides.Publication = nil
	case Relay:
		r.Profile.Overrides.Relay = nil
	case Announcements:
		r.Profile.Overrides.Announcements = nil
	case Delivery:
		r.Profile.Overrides.Delivery = nil
	case MTU:
		r.Profile.Overrides.MTU = nil
	case Timing:
		r.Profile.Overrides.Timing = nil
	case Limits:
		r.Profile.Overrides.Limits = nil
	case TLS:
		r.Profile.Overrides.TLS = nil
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
	if d := p.Overrides.Delivery; d != nil && !d.Multicast && len(d.Groups) > 0 {
		active := *d
		active.Groups = nil
		p.Overrides.Delivery = &active
	}
	return &p
}

func ValidateSubscriptions(groups []netip.Addr) error {
	for _, group := range groups {
		if !packet.ValidMulticastGroup(group) {
			return i18n.Problem{Code: "delivery.invalid"}
		}
	}
	return nil
}

func (r *Record) checkedDeployment() (*service.Profile, error) {
	if r.Profile.Overrides.Active() {
		base, edited := r.Base.Settings(service.NodeOverrides{}), r.categorySettings()
		for _, category := range nodeCategories {
			if !nodeDiffers(category, &base, &edited) {
				r.Restore(category)
			}
		}
	}
	if d := r.Profile.Overrides.Delivery; d != nil && !d.Multicast {
		if err := ValidateSubscriptions(d.Groups); err != nil {
			return nil, err
		}
	}
	if r.Profile.DisableFirewall && r.Profile.Firewall != nil {
		if _, err := firewall.Compile(r.Profile.Firewall); err != nil {
			return nil, err
		}
	}
	p := r.Deployment()
	data, err := p.ExportYAML()
	clear(data)
	if err != nil {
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
	deployment, err := r.checkedDeployment()
	if err != nil {
		return err
	}
	p, info := r.Profile, r.Base
	if !fresh || p.Mode != info.Mode || !slices.Equal(p.Forwards, info.Forwards) || p.Entrypoints != nil || p.Imports != nil ||
		p.PathPolicy != nil || p.Firewall != nil || p.DisableFirewall || p.Overrides.Active() {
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

// ValidateAnnouncements also checks saved forwarding rules while VPN mode is active.
func (r Record) ValidateAnnouncements() error {
	info := r.Info
	a := r.Settings().Announcements
	for _, p := range a.Prefixes {
		if !info.Member.AllowsRoute(p) {
			return i18n.Problem{Code: "announce.denied", Value: p.String()}
		}
	}
	for _, ip := range a.AnycastIPs {
		if !slices.Contains(info.Member.AnycastIPs, ip) {
			return i18n.Problem{Code: "announce.denied", Value: ip.String()}
		}
	}
	info.AnycastIPs = a.AnycastIPs
	if err := info.ValidateForwards(r.Profile.Forwards); err != nil {
		return i18n.Problem{Code: "announce.forward", Value: err.Error()}
	}
	return nil
}

func (r Record) ValidateListeners() error {
	l := r.Settings().Listen
	if l.Automatic {
		return nil
	}
	if r.Profile.Mode == service.ModeVPN {
		for _, ep := range l.List() {
			if p := ep.Address.Port(); p > 0 && p < 1024 {
				return i18n.Problem{Code: "listen.port"}
			}
		}
	}
	for _, entry := range r.Entrypoints() {
		if raw, udp := strings.CutPrefix(entry, "udp://"); udp {
			ap, err := netip.ParseAddrPort(raw)
			if err != nil || !l.SupportsUDP(ap.Addr()) {
				return i18n.Problem{Code: "paths.udp"}
			}
		}
	}
	return nil
}
