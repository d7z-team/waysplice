package service

import (
	"bytes"
	"context"
	"slices"
	"strings"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/internal/sets"
	"gopkg.d7z.net/waysplice/service/localapi"
)

func (c *config) reportRestartFields(next *settings, set *deploymentCredentials, report *localapi.Report) {
	changed := func(name string, diff bool) {
		if diff {
			report.Restart = append(report.Restart, name)
		}
	}
	changed("management", c.socketPath != next.socketPath)
	changed("max_sessions", c.MaxSessions != next.MaxSessions)
	changed("max_circuits", c.MaxCircuits != next.MaxCircuits)
	changed("circuits_per_neighbor", c.CircuitsPerNeighbor != next.CircuitsPerNeighbor)
	changed("relay", c.Relay != next.Relay)
	changed("anycast_ips", !slices.Equal(c.AnycastIPs, next.AnycastIPs))
	changed("broadcast", c.Broadcast != next.Broadcast)
	changed("multicast", c.Multicast.Enabled != next.Multicast.Enabled || !slices.Equal(c.Multicast.Groups, next.Multicast.Groups))
	changed("bytes_per_second", c.BytesPerSecond != next.BytesPerSecond)
	a, b := c.Transport, next.Transport
	changed("transport.listen", !a.Listen.Equal(b.Listen))
	if c.UpstreamPeer == (waysplice.PeerID{}) && next.UpstreamPeer == (waysplice.PeerID{}) {
		changed("transport.hide_endpoints", a.HideEndpoints != b.HideEndpoints)
		changed("transport.advertise", !a.HideEndpoints && !b.HideEndpoints && !a.Advertise.SameAddresses(&b.Advertise))
	}
	changed("transport.interface", a.Interface != b.Interface)
	changed("transport.socket_mark", a.SocketMark != b.SocketMark)
	changed("transport.tcp_fallback", a.TCPFallback != b.TCPFallback)
	changed("transport.udp_fallback", a.UDPFallback != b.UDPFallback)
	changed("transport.alpn", !slices.Equal(a.ALPN, b.ALPN))
	changed("transport.curve_preferences", !slices.Equal(a.CurvePreferences, b.CurvePreferences))
	changed("interface.mode", c.Interface.Mode != next.Interface.Mode || c.vpn != next.vpn)
	changed("interface.name", c.Interface.Name != next.Interface.Name)
	changed("interface.mtu", c.Interface.MTU != next.Interface.MTU)
	changed("interface.route_table", c.Interface.RouteTable != next.Interface.RouteTable)
	changed("routes", !slices.Equal(c.Routes.Advertise, next.Routes.Advertise) || len(c.Routes.Accept) != len(next.Routes.Accept) || !sets.Equal(c.Routes.Accept, next.Routes.Accept))
	if err := validateForwardProtocols(next.Forwards); err != nil {
		report.Failed = append(report.Failed, err.Error())
	} else {
		changed("forwards", !slices.Equal(c.Forwards, next.Forwards))
	}
	changed("forwarding", c.Forwarding != next.Forwarding)
	changed("keepalive_peers", !sets.Equal(c.KeepalivePeers, next.KeepalivePeers))
	changed("probe.interval", c.Probe.Interval != next.Probe.Interval)
	changed("probe.failure_threshold", c.Probe.FailureThreshold != next.Probe.FailureThreshold)
	changed("dial_timeout", c.DialTimeout != next.DialTimeout)

	cluster, local := c.cluster, c.identity.ID
	if set.identity.ID != (waysplice.PeerID{}) {
		cluster, local = set.cluster, set.identity.ID
	}
	contacts, err := next.parseStaticPeers(cluster, local)
	if err != nil {
		report.Failed = append(report.Failed, err.Error())
		return
	}
	changed("static_peers", !sets.Equal(c.StaticPeers, contacts.ordered))
	changed("upstream_peer", c.UpstreamPeer != next.UpstreamPeer)
}

func (c *config) reload(ctx context.Context, node *waysplice.Node, r *trustPolicy) localapi.Report {
	var report localapi.Report
	record := func(name string, changed bool, err error) {
		switch {
		case err != nil:
			message := err.Error()
			if !strings.HasPrefix(message, name+".") && !strings.HasPrefix(message, name+":") {
				message = name + ": " + message
			}
			report.Failed = append(report.Failed, message)
		case changed:
			report.Applied = append(report.Applied, name)
		default:
			report.Unchanged = append(report.Unchanged, name)
		}
	}

	var trustChanged bool
	next, profile, readErr := c.host.readSettings(c.path)
	if readErr != nil {
		record("config", false, readErr)
		if c.host.Profile != nil {
			return report
		}
		next = c.settings
	} else {
		filter, err := profile.firewall(next)
		changed := err == nil && !c.opts.Firewall.Equal(filter)
		if changed {
			err = node.ApplyFirewall(filter)
			if err == nil {
				c.opts.Firewall = filter
			}
		}
		record("firewall", changed, err)
		policy, err := profile.pathPolicy(next)
		changed = err == nil && !c.opts.PathPolicy.Equal(policy)
		if changed {
			err = node.ApplyPathPolicy(policy)
			if err == nil {
				c.opts.PathPolicy = policy
			}
		}
		record("path_policy", changed, err)
		trustChanged, err = r.load(next)
		record("trust", trustChanged, err)
	}
	// A replacement may be incomplete while an unrelated denial must take effect.
	set, err := next.loadCredentials(profile, c.host.KeyPassword)
	if err == nil {
		err = c.checkAdvertisements(set.identity)
	}
	if readErr == nil {
		c.reportRestartFields(next, &set, &report)
	}
	auth := &c.opts.Auth
	active := &auth.Certificates
	switch {
	case err != nil:
		record("credentials", false, err)
	case !set.rootCA.Equal(auth.RootCA):
		report.Restart = append(report.Restart, "pki.root_ca")
	case !set.clusterCA.Equal(auth.ClusterCA):
		report.Restart = append(report.Restart, "pki.cluster_ca")
	case set.identity.ID != node.ID() || set.identity.Addresses != node.Addresses():
		report.Restart = append(report.Restart, "pki.identity")
	case slices.EqualFunc(active.Node.Certificate, set.Node.Certificate, bytes.Equal) && slices.EqualFunc(active.Grant, set.Grant, bytes.Equal):
		c.pki = next.pki
		record("credentials", false, nil)
	default:
		err = node.ReloadCertificates(ctx, set.LocalCertificates)
		record("credentials", true, err)
		if err == nil {
			*active = set.LocalCertificates
			c.pki = next.pki
			record("trust.policy", trustChanged, nil)
			return report
		}
	}
	record("trust.policy", trustChanged, node.Revalidate(ctx))
	return report
}
