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
	"gopkg.d7z.net/waysplice/internal/netlisten"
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
	for _, s := range []*service.NodeSettings{&a, &b} {
		if !s.Delivery.Multicast {
			s.Delivery.Groups = nil
		}
		if s.UpstreamPeer != (waysplice.PeerID{}) || s.Publication.Hide {
			s.Publication = service.EndpointPolicy{Hide: true}
		}
		if next.Profile.Mode == service.ModeVPN {
			s.Forwarding = service.Forwarding{}
		}
	}
	if !sets.Equal(a.DenyPeers, b.DenyPeers) || !sets.Equal(a.DenyCertificates, b.DenyCertificates) {
		return Reconnect
	}
	for _, category := range nodeCategories {
		if nodeDiffers(category, &a, &b) {
			return Reconnect
		}
	}

	// The host can apply one live change at a time.
	change := SaveOnly
	if !SameChains(r.Profile, next.Profile) {
		change = ReplaceCertificates
	}
	if !r.Paths().Equal(next.Paths()) {
		if change != SaveOnly {
			return Reconnect
		}
		change = ApplyPaths
	}
	if !r.Firewall().Equal(next.Firewall()) {
		if change != SaveOnly {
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

func (r Record) Firewall() firewall.Config {
	if v := r.Profile.Firewall; v != nil {
		return *v
	}
	return r.Base.Firewall
}

// Edited compares persisted choices, including overrides that are currently inactive.
func (r Record) Edited(next Record) bool {
	a, b := r.Profile, next.Profile
	return r.Name != next.Name || r.Group != next.Group || !r.DNS.equal(next.DNS) ||
		!bytes.Equal(a.Config, b.Config) || !SameChains(a, b) ||
		!sets.Equal(a.Overrides.DenyPeers, b.Overrides.DenyPeers) ||
		!sets.Equal(a.Overrides.DenyCertificates, b.Overrides.DenyCertificates) ||
		(a.Firewall == nil) != (b.Firewall == nil) ||
		(a.Entrypoints == nil) != (b.Entrypoints == nil) || (a.Imports == nil) != (b.Imports == nil) ||
		(a.PathPolicy == nil) != (b.PathPolicy == nil) || len(r.Differences(next)) > 0
}

type Category string

const (
	Mode          Category = "settings.mode"
	Forwards      Category = "network.forward"
	Forwarding    Category = "forward.timeouts"
	Entrypoints   Category = "identity.peers"
	Routes        Category = "network.routes"
	Paths         Category = "lookup.pathPolicy"
	Firewall      Category = "network.firewall"
	Upstream      Category = "paths.upstream"
	Keepalive     Category = "paths.keepalive"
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
	nodeCategories = []Category{Listen, Upstream, Keepalive, Publication, Relay, Announcements, Delivery, MTU, Timing, Limits, TLS, Forwarding}
	categories     = slices.Concat([]Category{Mode, Forwards, Entrypoints, Routes, Paths, Firewall}, nodeCategories)
)

func (r Record) Settings() service.NodeSettings {
	return r.Base.Settings(r.Profile.Overrides)
}

// The local deny list is independent of the inherited list and has no restore category.
func (r Record) categorySettings() service.NodeSettings {
	o := r.Profile.Overrides
	o.DenyList = service.DenyList{}
	return r.Base.Settings(o)
}

func nodeDiffers(category Category, a, b *service.NodeSettings) bool {
	switch category {
	case Upstream:
		return a.UpstreamPeer != b.UpstreamPeer
	case Keepalive:
		return !sets.Equal(a.KeepalivePeers, b.KeepalivePeers)
	case Listen:
		return !a.Listen.Equal(b.Listen)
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
		return !slices.Equal(a.TLS.ALPN, b.TLS.ALPN) || !slices.Equal(a.TLS.CurvePreferences, b.TLS.CurvePreferences)
	case Forwarding:
		return a.Forwarding != b.Forwarding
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
	add(Firewall, !r.Firewall().Equal(next.Firewall()))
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
	r.Profile.Overrides.DenyList = service.DenyList{}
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
	case Upstream:
		r.Profile.Overrides.UpstreamPeer = nil
	case Keepalive:
		r.Profile.Overrides.KeepalivePeers = nil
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
	case Forwarding:
		r.Profile.Overrides.Forwarding = nil
	}
}

// Deployment excludes dormant settings from the privileged channel.
func (r Record) Deployment() *service.Profile {
	p := r.Profile
	// JSON null would turn an explicitly cleared list into an inherited value.
	if p.Entrypoints != nil && *p.Entrypoints == nil {
		p.Entrypoints = &[]string{}
	}
	if p.Overrides.KeepalivePeers != nil && *p.Overrides.KeepalivePeers == nil {
		p.Overrides.KeepalivePeers = &[]netip.Addr{}
	}
	if p.Imports != nil && *p.Imports == nil {
		p.Imports = &waysplice.ImportedRoutes{}
	}
	if p.Mode == service.ModeVPN {
		p.Forwards = nil
		p.Overrides.Forwarding = nil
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
	if r.Profile.Mode == service.ModeVPN {
		if err := r.Profile.Overrides.Forwarding.Validate(); err != nil {
			return nil, err
		}
	}
	if err := r.ValidateUpstream(); err != nil {
		return nil, err
	}
	p := r.Deployment()
	data, err := p.ExportYAML()
	clear(data)
	if err != nil {
		return nil, err
	}
	return p, nil
}

func hasOverrides(p *service.Profile) bool {
	return p.Mode != "" || p.Forwards != nil || p.Entrypoints != nil || p.Imports != nil ||
		p.PathPolicy != nil || p.Firewall != nil || p.Overrides.Active()
}

func (r *Record) Inspect(ctx context.Context) error {
	return r.inspect(ctx, r.Profile.Mode == "" && r.Profile.Forwards == nil)
}

func (r *Record) inspect(ctx context.Context, inheritForwards bool) error {
	checkOverrides := r.Base.Mode != "" || hasOverrides(&r.Profile)
	if r.Base.Mode == "" {
		p := r.Profile
		base, err := service.InspectProfile(ctx, &service.Profile{Config: p.Config, Root: p.Root, Node: p.Node, Grant: p.Grant, Key: p.Key})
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
	info := r.Base
	if checkOverrides {
		info, err = service.InspectProfile(ctx, deployment)
		if err != nil {
			return err
		}
		if info.Mode == service.ModeVPN {
			if err = info.ValidateForwards(r.Profile.Forwards); err != nil {
				return err
			}
		}
	}
	dns, err := r.DNS.Validate(info.Routes)
	if err != nil {
		return err
	}
	if r.Profile.Entrypoints != nil {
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
	allowsRoute := info.Member.AllowsRoute
	allowsVIP := func(ip netip.Addr) bool { return slices.Contains(info.Member.AnycastIPs, ip) }
	if plan := info.TemplateCluster; plan != nil {
		allowsRoute, allowsVIP = plan.AllowsRoute, plan.ValidAnycast
	}
	for _, p := range a.Prefixes {
		if !allowsRoute(p) {
			return i18n.Problem{Code: "announce.denied", Value: p.String()}
		}
	}
	for _, ip := range a.AnycastIPs {
		if !allowsVIP(ip) {
			return i18n.Problem{Code: "announce.denied", Value: ip.String()}
		}
	}
	info.AnycastIPs = a.AnycastIPs
	if err := info.ValidateForwards(r.Profile.Forwards); err != nil {
		return i18n.Problem{Code: "announce.forward", Value: err.Error()}
	}
	return nil
}

func (r Record) ValidateUpstream() error {
	upstream := r.Settings().UpstreamPeer
	if upstream == (waysplice.PeerID{}) {
		return nil
	}
	if upstream == r.Info.Member.ID {
		return i18n.Problem{Code: "identity.invalidPeer"}
	}
	if len(r.Entrypoints()) == 0 {
		return i18n.Problem{Code: "paths.upstreamRequired"}
	}
	return nil
}

// ValidateEndpoint checks a single draft entry before replacing the old value.
func (r Record) ValidateEndpoint(category Category, old, text string) error {
	scheme, address, _ := strings.Cut(text, "://")
	if strings.EqualFold(scheme, "ws") || strings.EqualFold(scheme, "wss") {
		u, err := netlisten.ParseWebSocket(text, category == Listen)
		if err != nil || category == Publication {
			return i18n.Problem{Code: "error.websocket"}
		}
		if category == Listen {
			return r.validateBindings(old, waysplice.Endpoint{Network: "ws", Address: netip.AddrPortFrom(u.IP, u.PortNumber)})
		}
		for _, other := range r.Entrypoints() {
			if other == old {
				continue
			}
			if v, err := netlisten.ParseWebSocket(other, false); err == nil && v.String() == u.String() {
				return i18n.Problem{Code: "error.duplicate"}
			}
		}
		return nil
	}

	addr, err := netip.ParseAddrPort(address)
	ep := waysplice.Endpoint{Network: scheme, Address: addr}
	if category == Listen {
		if err != nil || scheme != "tcp" && scheme != "udp" || addr.Addr().Is4In6() || addr.Addr().IsMulticast() {
			return i18n.Problem{Code: "error.endpoint"}
		}
		return r.validateBindings(old, ep)
	}
	if err != nil || !ep.Valid() {
		return i18n.Problem{Code: "error.endpoint"}
	}
	settings := r.Settings()
	switch category {
	case Entrypoints:
		if scheme == "udp" && !settings.Listen.SupportsUDP(addr.Addr()) {
			return i18n.Problem{Code: "paths.udp"}
		}
		if text != old && slices.Contains(r.Entrypoints(), text) {
			return i18n.Problem{Code: "error.duplicate"}
		}
	case Publication:
		if text != old && slices.Contains(settings.Publication.List(), ep) {
			return i18n.Problem{Code: "error.duplicate"}
		}
	}
	return nil
}

func (r Record) validateBindings(old string, candidate waysplice.Endpoint) error {
	occupied := netlisten.Bindings{}
	reserve := func(network string, addr netip.AddrPort) error {
		if port := addr.Port(); r.Profile.Mode == service.ModeVPN && port != 0 && port < 1024 {
			return i18n.Problem{Code: "listen.port"}
		}
		if !occupied.Reserve(network, addr) {
			return i18n.Problem{Code: "listen.conflict"}
		}
		return nil
	}
	if candidate.Address.IsValid() {
		if err := reserve(candidate.Network, candidate.Address); err != nil {
			return err
		}
	}
	l := r.Settings().Listen
	if l == nil || l.Automatic {
		return nil
	}
	for _, ep := range l.List() {
		if old == ep.Network+"://"+ep.Address.String() {
			continue
		}
		if ep.Network == candidate.Network && ep.Address.Addr().Is4() == candidate.Address.Addr().Is4() {
			return i18n.Problem{Code: "listen.family"}
		}
		if err := reserve(ep.Network, ep.Address); err != nil {
			return err
		}
	}
	for _, raw := range l.WS {
		if old == raw {
			continue
		}
		u, err := netlisten.ParseWebSocket(raw, true)
		if err != nil {
			return i18n.Problem{Code: "error.websocket"}
		}
		if err := reserve("tcp", netip.AddrPortFrom(u.IP, u.PortNumber)); err != nil {
			return err
		}
	}
	return nil
}

func (r Record) ValidateListeners() error {
	if err := r.validateBindings("", waysplice.Endpoint{}); err != nil {
		return err
	}
	l := r.Settings().Listen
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
