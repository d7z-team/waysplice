package service

import (
	"errors"
	"net/netip"
	"slices"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/pki"
)

// InspectClusterTemplate checks settings before a recipient is selected.
// Use InspectTemplate with the actual grant before issuing or deploying.
func InspectClusterTemplate(data []byte, cluster pki.Cluster) (ProfileInfo, error) {
	if len(data) == 0 {
		return ProfileInfo{}, errors.New("empty cluster template")
	}
	p := &Profile{Config: data}
	settings, err := p.effectiveSettings()
	if err != nil {
		return ProfileInfo{}, err
	}
	c := config{settings: settings, cluster: cluster, clusterTemplate: true}
	info, err := c.inspectDeployment(p, &deploymentCredentials{})
	if err != nil {
		return ProfileInfo{}, err
	}
	info.Member, info.TemplateCluster = pki.Identity{}, &cluster
	return info, nil
}

// A mesh listener can fix the future member's primary address. For unbound
// families, choose a stand-in that cannot conflict with a gateway or peer.
func templateAddresses(cluster pki.Cluster, rules []ForwardRule, imports waysplice.ImportedRoutes, policy waysplice.PathPolicy, keepalive []netip.Addr) pki.Addresses {
	remote := make(map[netip.Addr]bool, len(imports)+len(policy.Peers)+len(keepalive))
	for _, route := range imports {
		remote[route.Via] = true
	}
	for _, ip := range keepalive {
		remote[ip] = true
	}
	for ip := range policy.Peers {
		remote[ip] = true
	}
	available := func(prefix netip.Prefix) netip.Addr {
		for ip := range cluster.MemberAddresses(prefix) {
			if !remote[ip] {
				return ip
			}
		}
		return netip.Addr{}
	}
	v4, v6 := cluster.MemberPrefixes()
	pair := pki.Addresses{IPv4: available(v4), IPv6: available(v6)}
	for _, rule := range rules {
		if rule.Direction != ForwardMeshToHost {
			continue
		}
		ap, err := netip.ParseAddrPort(rule.Listen)
		if err == nil && cluster.ValidPrimary(ap.Addr()) {
			if ap.Addr().Is4() {
				pair.IPv4 = ap.Addr()
			} else {
				pair.IPv6 = ap.Addr()
			}
		}
	}
	return pair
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

// RestrictTemplate proposes a deployment for a narrower grant. The caller
// reviews the removed addresses and bindings before accepting the new YAML.
func RestrictTemplate(config []byte, member pki.Identity) ([]byte, []string, error) {
	p := Profile{Config: config}
	c, err := p.effectiveSettings()
	if err != nil {
		return nil, nil, err
	}
	var removed []string
	c.Routes.Advertise = slices.DeleteFunc(c.Routes.Advertise, func(prefix netip.Prefix) bool {
		if member.AllowsRoute(prefix) {
			return false
		}
		removed = append(removed, prefix.String())
		return true
	})
	var withdrawn []netip.Addr
	c.AnycastIPs = slices.DeleteFunc(c.AnycastIPs, func(ip netip.Addr) bool {
		if slices.Contains(member.AnycastIPs, ip) {
			return false
		}
		removed = append(removed, ip.String())
		withdrawn = append(withdrawn, ip)
		return true
	})
	c.Forwards = slices.DeleteFunc(c.Forwards, func(rule ForwardRule) bool {
		ap, err := netip.ParseAddrPort(rule.Listen)
		if err != nil || rule.Direction != ForwardMeshToHost || !slices.Contains(withdrawn, ap.Addr()) {
			return false
		}
		removed = append(removed, rule.Protocol+"://"+rule.Listen+" → "+rule.Target)
		return true
	})
	data, err := c.marshalConfig(&p, credentialSources{})
	return data, removed, err
}
