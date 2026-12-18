package service

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"time"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/firewall"
	"gopkg.d7z.net/waysplice/internal/sets"
	"gopkg.d7z.net/waysplice/pki"
)

// Client modes select an OS interface or a private user-space stack.
const (
	ModeVPN     = "vpn"
	ModeForward = "forward"
)

// Profile contains node.yml and the four PEM files of a portable deployment.
type Profile struct {
	Config, Root, Node, Grant, Key []byte
	// With no Mode, nonempty Forwards replace the YAML rules before mode selection.
	// An explicit Mode replaces both YAML settings. ModeVPN requires empty Forwards.
	Mode     string
	Forwards []ForwardRule
	// Nil inherits the deployment. A non-nil empty list clears that category.
	Entrypoints *[]string
	Imports     *waysplice.ImportedRoutes
	PathPolicy  *waysplice.PathPolicy
	Firewall    *firewall.Config
	// DisableFirewall takes precedence over saved rules.
	DisableFirewall bool
}

// ProfileInfo describes the validated deployment without the private key.
type ProfileInfo struct {
	Mode                      string
	Forwards                  []ForwardRule
	Member                    pki.Identity
	Root, Cluster             string
	NodeExpires, GrantExpires time.Time
	Entrypoints               []string
	// Listen is nil for automatic UDP listeners and empty for dial-only profiles.
	Listen     []waysplice.Endpoint
	PathPolicy waysplice.PathPolicy
	startup    *settings
	AnycastIPs []netip.Addr
	Advertise  []netip.Prefix
	Relay      bool
	Routes     []netip.Prefix
	Imports    waysplice.ImportedRoutes
	MTU        uint32
	Firewall   *firewall.Config
}

func (c *settings) configureProfile(p *Profile) error {
	for _, field := range []struct {
		name string
		set  bool
	}{
		{"management", c.Management},
		{"trust.deny_certificates", len(c.Trust.DenyCertificates) > 0},
		{"interface.name", c.Interface.Name != ""},
		{"interface.route_table", c.Interface.RouteTable != 0},
		{"transport.interface", c.Transport.Interface != ""},
		{"transport.socket_mark", c.Transport.SocketMark != 0},
	} {
		if field.set {
			return fmt.Errorf("%s is managed by the host and cannot be set in a profile", field.name)
		}
	}
	if p.Entrypoints != nil {
		c.StaticPeers = *p.Entrypoints
	}
	if p.Imports != nil {
		c.Routes.Accept = *p.Imports
	}
	if p.Mode == "" && len(p.Forwards) > 0 {
		c.Forwards = p.Forwards
	}
	mode := ModeVPN
	switch c.Interface.Mode {
	case "":
		if len(c.Forwards) > 0 {
			mode = ModeForward
		}
	case "netstack":
		mode = ModeForward
	case "tun", "external":
		if len(c.Forwards) > 0 {
			return errors.New("forwards require netstack")
		}
	default:
		return fmt.Errorf("unsupported profile interface %q", c.Interface.Mode)
	}
	if p.Mode != "" {
		mode, c.Forwards = p.Mode, p.Forwards
	}
	switch mode {
	case ModeForward:
		c.Interface.Mode = "netstack"
		return nil
	case ModeVPN:
		if len(c.Forwards) > 0 {
			return errors.New("VPN cannot run forwards")
		}
	default:
		return fmt.Errorf("invalid profile mode %q", mode)
	}
	c.Interface.Mode = "tun"
	return nil
}

// InspectProfile checks an in-memory deployment without changing the host or starting I/O.
func InspectProfile(ctx context.Context, profile *Profile) (ProfileInfo, error) {
	var info ProfileInfo
	c, err := loadConfig("", Options{Profile: func() *Profile { return profile }})
	if err != nil {
		return info, err
	}
	node, _, err := c.prepare(ctx, true)
	if err != nil {
		return info, err
	}
	defer node.Close()
	mtu, err := node.LinkMTU(c.Interface.MTU)
	if err != nil {
		return info, err
	}
	status := node.ControlStatus()
	mode := ModeVPN
	if c.Interface.Mode == "netstack" {
		mode = ModeForward
	}
	info = ProfileInfo{
		Mode: mode, Forwards: c.Forwards,
		Member:      c.identity,
		Root:        fmt.Sprintf("%x", sha256.Sum256(c.opts.Auth.RootCA.Raw)),
		Cluster:     fmt.Sprintf("%x", sha256.Sum256(c.opts.Auth.ClusterCA.Raw)),
		NodeExpires: status.NodeExpires, GrantExpires: status.GrantExpires,
		PathPolicy: c.opts.PathPolicy, AnycastIPs: node.LocalAnycastIPs(),
		Advertise: c.Routes.Advertise, Relay: c.Relay,
		Routes:  node.InterfacePrefixes(waysplice.RouteTable{}),
		Imports: c.Routes.Accept, MTU: mtu, Firewall: c.opts.Firewall,
	}
	for _, ep := range c.opts.Auth.TrustedEndpoints {
		info.Entrypoints = append(info.Entrypoints, ep.Network+"://"+ep.Address.String())
	}
	if c.Transport.Listen != nil {
		info.Listen = append([]waysplice.Endpoint{}, c.Transport.Listen.list()...)
	}
	info.startup = c.settings
	return info, context.Cause(ctx)
}

// StartupChanges reports deployment changes outside the client's editable
// settings. The caller compares effective mode, forwards, entrypoints, routes and policies.
func (info ProfileInfo) StartupChanges(next ProfileInfo) []string {
	if info.startup == next.startup || info.startup == nil || next.startup == nil {
		return nil
	}
	a, b := *info.startup, *next.startup
	// On Linux the VPN mode also sets the host-managed route table and socket mark.
	a.Interface.Mode = b.Interface.Mode
	a.Interface.RouteTable = b.Interface.RouteTable
	a.Transport.SocketMark = b.Transport.SocketMark
	a.Forwards = b.Forwards
	a.Routes.Accept = b.Routes.Accept
	c := config{settings: &a}
	changes := c.restartFields(&b)
	if !sets.Equal(a.Trust.DenyPeers, b.Trust.DenyPeers) {
		changes = append(changes, "trust.deny_peers")
	}
	return changes
}

func (p *Profile) pathPolicy(c *settings) (waysplice.PathPolicy, error) {
	if p == nil || p.PathPolicy == nil {
		return c.PathPolicy.parse()
	}
	policy := *p.PathPolicy
	policy.Peers = maps.Clone(policy.Peers)
	return policy, nil
}

func (p *Profile) firewall(c *settings) (*firewall.Config, error) {
	if p == nil || (!p.DisableFirewall && p.Firewall == nil) {
		return parseFirewall(c.Firewall)
	}
	if p.DisableFirewall {
		return nil, nil //nolint:nilnil // An absent filter allows all authenticated IP traffic.
	}
	return p.Firewall, nil
}
