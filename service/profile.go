package service

import (
	"cmp"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"time"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/firewall"
	"gopkg.d7z.net/waysplice/internal/policyyaml"
	"gopkg.d7z.net/waysplice/internal/sets"
	"gopkg.d7z.net/waysplice/pki"
)

// Client modes select an OS interface or a private user-space stack.
const (
	ModeVPN     = "vpn"
	ModeForward = "forward"
)

// Profile holds node YAML in Config and separate PEM credentials in Root,
// Node, Grant and Key. Config must omit pki and host-managed settings.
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
	Overrides       NodeOverrides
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
	if err := p.Overrides.Listen.validate(); err != nil {
		return err
	}
	c.applyOverrides(p.Overrides)
	if p.Overrides.Delivery != nil && !c.Multicast.Enabled {
		c.Multicast.Groups = nil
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
	case "netstack":
		mode = ModeForward
	case ModeVPN, "tun", "external":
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
	c.Interface.Mode = ModeVPN
	return nil
}

// InspectProfile returns offline deployment details for an unencrypted node key.
// For encrypted keys, use Check with Options.KeyPassword.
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
	info = c.profileInfo()
	info.Root = fmt.Sprintf("%x", sha256.Sum256(c.opts.Auth.RootCA.Raw))
	info.Cluster = fmt.Sprintf("%x", sha256.Sum256(c.opts.Auth.ClusterCA.Raw))
	info.NodeExpires, info.GrantExpires = status.NodeExpires, status.GrantExpires
	info.Routes, info.MTU = node.InterfacePrefixes(waysplice.RouteTable{}), mtu
	info.AnycastIPs = node.LocalAnycastIPs()
	return info, context.Cause(ctx)
}

// InspectTemplate validates a portable deployment against a proposed member
// without the applicant's private key or a network device. With both chains
// and Root, it also validates their structure against that root. The caller
// decides whether to trust the root.
func InspectTemplate(p *Profile, cluster pki.Cluster, member pki.Identity) (ProfileInfo, error) {
	var info ProfileInfo
	opts := Options{Profile: func() *Profile { return p }}
	settings, _, err := opts.readSettings("")
	if err != nil {
		return info, err
	}
	c := config{settings: settings, identity: member, cluster: cluster}
	if err = c.configure(p); err != nil {
		return info, err
	}
	if _, err := settings.Trust.deniedPeers(); err != nil {
		return info, err
	}
	var set deploymentCredentials
	if len(p.Node)+len(p.Grant) > 0 {
		if err := set.readChains(p); err != nil {
			return info, err
		}
		if set.root != nil {
			c.opts.Auth.RootCA = set.root
			public := *p
			public.Key = nil
			if _, err := public.marshalDeployment(); err != nil {
				return info, err
			}
		}
		c.opts.Auth.Certificates = set.LocalCertificates
	}
	routes, err := c.opts.ValidateDeployment(cluster, member)
	if err != nil {
		return info, err
	}
	info = c.profileInfo()
	if set.root != nil {
		info.Root = fmt.Sprintf("%x", sha256.Sum256(set.root.Raw))
		info.Cluster = fmt.Sprintf("%x", sha256.Sum256(set.cluster.Raw))
		info.NodeExpires, info.GrantExpires = set.Node.Leaf.NotAfter, set.grant.NotAfter
	}
	info.MTU = cmp.Or(c.Interface.MTU, waysplice.DefaultMTU)
	info.Routes = routes
	return info, nil
}

func (c *config) profileInfo() ProfileInfo {
	mode := ModeVPN
	if c.Interface.Mode == "netstack" {
		mode = ModeForward
	}
	info := ProfileInfo{
		Mode: mode, Forwards: c.Forwards, Member: c.identity, PathPolicy: c.opts.PathPolicy,
		AnycastIPs: c.AnycastIPs, Advertise: c.Routes.Advertise, Relay: c.Relay,
		Imports: c.Routes.Accept, Firewall: c.opts.Firewall,
	}
	for _, ep := range c.opts.Auth.TrustedEndpoints {
		info.Entrypoints = append(info.Entrypoints, ep.Network+"://"+ep.Address.String())
	}
	if c.Transport.Listen == nil {
		info.Listen = udpListeners(defaultUDPPort).List()
	} else if !c.Transport.Listen.Automatic {
		info.Listen = c.Transport.Listen.List()
	}
	info.startup = c.settings
	return info
}

// StartupChanges reports changed node settings and trust policy, excluding mode,
// forwards, entrypoints, accepted routes, path policy and firewall.
func (info ProfileInfo) StartupChanges(next ProfileInfo) []string {
	if info.startup == next.startup || info.startup == nil || next.startup == nil {
		return nil
	}
	a, b := *info.startup, *next.startup
	// On Linux the VPN mode also sets the host-managed route table and socket mark.
	a.Interface.Mode, a.vpn = b.Interface.Mode, b.vpn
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
		return policyyaml.DecodePaths(c.PathPolicy)
	}
	policy := *p.PathPolicy
	policy.Peers = maps.Clone(policy.Peers)
	return policy, nil
}

func (p *Profile) firewall(c *settings) (*firewall.Config, error) {
	if p == nil || (!p.DisableFirewall && p.Firewall == nil) {
		return policyyaml.DecodeFirewall(c.Firewall, policyyaml.GroupCSV)
	}
	if p.DisableFirewall {
		return nil, nil //nolint:nilnil // An absent filter allows all authenticated IP traffic.
	}
	return p.Firewall, nil
}
