package service

import (
	"cmp"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"time"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/firewall"
	"gopkg.d7z.net/waysplice/internal/policyyaml"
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
	// To inherit the YAML mode and rules, leave Mode empty and Forwards nil.
	// ModeForward replaces the rules, even with an empty list. ModeVPN requires empty Forwards.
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

// ProfileInfo describes a deployment without its private key. MTU and AnycastIPs
// are effective values. Use [ProfileInfo.Settings] for the editable values.
type ProfileInfo struct {
	Mode                      string
	Forwards                  []ForwardRule
	Member                    pki.Identity
	Root, Cluster             string
	NodeExpires, GrantExpires time.Time
	Entrypoints               []string
	PathPolicy                waysplice.PathPolicy
	AnycastIPs                []netip.Addr
	Routes                    []netip.Prefix
	Imports                   waysplice.ImportedRoutes
	MTU                       uint32
	Firewall                  *firewall.Config
	fields                    *nodeFields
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
	switch c.Interface.Mode {
	case "netstack":
	case ModeVPN, "tun", "external":
		if len(c.Forwards) > 0 {
			return errors.New("forwards require netstack")
		}
		c.Interface.Mode = ModeVPN
	default:
		return fmt.Errorf("unsupported profile interface %q", c.Interface.Mode)
	}
	switch p.Mode {
	case "":
		if p.Forwards != nil {
			return errors.New("overriding forwards requires forward mode")
		}
	case ModeForward:
		c.Interface.Mode, c.Forwards = "netstack", p.Forwards
	case ModeVPN:
		if len(p.Forwards) > 0 {
			return errors.New("VPN cannot run forwards")
		}
		c.Interface.Mode, c.Forwards = ModeVPN, nil
	default:
		return fmt.Errorf("invalid profile mode %q", p.Mode)
	}
	return nil
}

// InspectProfile checks the deployment and credential structure offline.
// An encrypted key is checked for format only. Use Check with Options.KeyPassword
// to verify that it matches the node certificate.
func InspectProfile(ctx context.Context, p *Profile) (ProfileInfo, error) {
	if err := context.Cause(ctx); err != nil {
		return ProfileInfo{}, err
	}
	settings, err := p.effectiveSettings()
	if err != nil {
		return ProfileInfo{}, err
	}
	var set deploymentCredentials
	if err := set.readMember(p); err != nil {
		return ProfileInfo{}, err
	}
	if err := set.inspectKey(p.Key); err != nil {
		return ProfileInfo{}, err
	}
	cluster, err := pki.ReadClusterCA(set.clusterCA)
	if err != nil {
		return ProfileInfo{}, err
	}
	c := config{settings: settings, cluster: cluster, identity: set.identity}
	info, err := c.inspectDeployment(p, &set)
	if err != nil {
		return ProfileInfo{}, err
	}
	return info, context.Cause(ctx)
}

// InspectTemplate validates a proposed member without a private key. With both
// chains and Root, it also verifies the chains against the supplied root.
// The caller decides whether to trust the root.
func InspectTemplate(p *Profile, cluster pki.Cluster, member pki.Identity) (ProfileInfo, error) {
	settings, err := p.effectiveSettings()
	if err != nil {
		return ProfileInfo{}, err
	}
	var set deploymentCredentials
	if len(p.Node)+len(p.Grant) > 0 {
		if err := set.readChains(p); err != nil {
			return ProfileInfo{}, err
		}
	}
	c := config{settings: settings, cluster: cluster, identity: member}
	info, err := c.inspectDeployment(p, &set)
	if err != nil || set.rootCA == nil {
		return info, err
	}
	// The size limit includes YAML indentation and the public PEM blocks.
	public := *p
	public.Key = nil
	if _, err := info.fields.marshal(public.inlinePEM(), info.PathPolicy, info.Firewall); err != nil {
		return ProfileInfo{}, err
	}
	return info, nil
}

func (c *config) inspectDeployment(p *Profile, set *deploymentCredentials) (ProfileInfo, error) {
	fields := c.nodeFields
	if err := c.resolveVPN(c.host); err != nil {
		return ProfileInfo{}, err
	}
	if err := c.configure(p, set); err != nil {
		return ProfileInfo{}, err
	}
	if _, err := c.Trust.deniedPeers(); err != nil {
		return ProfileInfo{}, err
	}
	routes, err := c.opts.ValidateDeployment(c.cluster, c.identity)
	if err != nil {
		return ProfileInfo{}, err
	}

	vips := slices.Clone(c.AnycastIPs)
	slices.SortFunc(vips, netip.Addr.Compare)
	info := ProfileInfo{
		Mode:       ModeVPN,
		Forwards:   c.Forwards,
		Member:     c.identity,
		PathPolicy: c.opts.PathPolicy,
		AnycastIPs: slices.Compact(vips),
		MTU:        cmp.Or(c.Interface.MTU, waysplice.DefaultMTU),
		Routes:     routes,
		Imports:    c.Routes.Accept,
		Firewall:   c.opts.Firewall,
		fields:     &fields,
	}
	if c.Interface.Mode == "netstack" {
		info.Mode = ModeForward
	}
	if set.rootCA != nil {
		info.Root = fmt.Sprintf("%x", sha256.Sum256(set.rootCA.Raw))
		info.Cluster = fmt.Sprintf("%x", sha256.Sum256(set.clusterCA.Raw))
		info.NodeExpires, info.GrantExpires = set.Node.Leaf.NotAfter, set.grantLeaf.NotAfter
	}
	for _, ep := range c.opts.Auth.TrustedEndpoints {
		info.Entrypoints = append(info.Entrypoints, ep.Network+"://"+ep.Address.String())
	}
	return info, nil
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
		return policyyaml.DecodeFirewall(c.Firewall)
	}
	if p.DisableFirewall {
		return nil, nil //nolint:nilnil // An absent filter allows all authenticated IP traffic.
	}
	return p.Firewall, nil
}
