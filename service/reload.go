package service

import (
	"bytes"
	"context"
	"fmt"
	"maps"
	"reflect"
	"slices"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/service/localapi"
)

// The active configuration contains unique values.
func sameSet[T comparable](active, next []T) bool {
	if len(active) != len(next) {
		return false
	}
	if slices.Equal(active, next) {
		return true
	}
	remaining := make(map[T]struct{}, len(active))
	for _, v := range active {
		remaining[v] = struct{}{}
	}
	for _, v := range next {
		delete(remaining, v)
	}
	return len(remaining) == 0
}

func (c *config) restartFields(next *settings) []string {
	var fields []string
	changed := func(name string, diff bool) {
		if diff {
			fields = append(fields, name)
		}
	}
	changed("management", c.host.SocketPath == "" && c.Management != next.Management)
	changed("pki.root_ca", c.PKI.RootCA != next.PKI.RootCA)
	changed("pki.cert", c.PKI.Cert != next.PKI.Cert)
	changed("pki.key", c.PKI.Key != next.PKI.Key)
	changed("pki.grant", c.PKI.Grant != next.PKI.Grant)
	changed("max_sessions", c.MaxSessions != next.MaxSessions)
	changed("max_circuits", c.MaxCircuits != next.MaxCircuits)
	changed("circuits_per_neighbor", c.CircuitsPerNeighbor != next.CircuitsPerNeighbor)
	changed("relay", c.Relay != next.Relay)
	changed("anycast_ips", !slices.Equal(c.AnycastIPs, next.AnycastIPs))
	changed("broadcast", c.Broadcast != next.Broadcast)
	changed("multicast", c.Multicast.Enabled != next.Multicast.Enabled || !slices.Equal(c.Multicast.Groups, next.Multicast.Groups))
	changed("bytes_per_second", c.BytesPerSecond != next.BytesPerSecond)
	a, b := c.Transport, next.Transport
	changed("transport.listen", !a.Listen.equal(b.Listen))
	changed("transport.advertise", !a.Advertise.equal(&b.Advertise))
	changed("transport.hide_endpoints", a.HideEndpoints != b.HideEndpoints)
	changed("transport.interface", a.Interface != b.Interface)
	changed("transport.socket_mark", a.SocketMark != b.SocketMark)
	changed("transport.alpn", a.ALPN != b.ALPN)
	changed("transport.curve_preferences", !slices.Equal(a.CurvePreferences, b.CurvePreferences))
	changed("interface.mode", c.Interface.Mode != next.Interface.Mode)
	changed("interface.name", c.Interface.Name != next.Interface.Name)
	changed("interface.mtu", c.Interface.MTU != next.Interface.MTU)
	changed("interface.route_table", c.Interface.RouteTable != next.Interface.RouteTable)
	changed("routes", !slices.Equal(c.Routes.Advertise, next.Routes.Advertise) || !sameSet(c.Routes.Accept, next.Routes.Accept))
	changed("forwards", !slices.Equal(c.Forwards, next.Forwards))
	changed("probe.interval", c.Probe.Interval != next.Probe.Interval)
	changed("probe.failure_threshold", c.Probe.FailureThreshold != next.Probe.FailureThreshold)
	changed("dial_timeout", c.DialTimeout != next.DialTimeout)
	return fields
}

func (c *config) reload(ctx context.Context, node *waysplice.Node, r *trustPolicy) localapi.Report {
	var report localapi.Report
	record := func(name string, changed bool, err error) {
		switch {
		case err != nil:
			report.Failed = append(report.Failed, fmt.Sprintf("%s: %v", name, err))
		case changed:
			report.Applied = append(report.Applied, name)
		default:
			report.Unchanged = append(report.Unchanged, name)
		}
	}

	var trustChanged bool
	next, profile, err := c.host.readSettings(c.path)
	if err != nil {
		record("config", false, err)
		if c.host.Profile != nil {
			return report
		}
	} else {
		report.Restart = c.restartFields(next)
		endpoints, parseErr := staticEndpoints(next.StaticPeers, c.cluster)
		if parseErr != nil {
			record("static_peers", false, parseErr)
		} else if !sameSet(c.opts.Auth.TrustedEndpoints, endpoints) {
			report.Restart = append(report.Restart, "static_peers")
		}
		filter, filterErr := parseFirewall(next.Firewall)
		switch {
		case filterErr != nil:
			record("firewall", false, filterErr)
		case filter == nil && c.opts.Firewall != nil:
			report.Restart = append(report.Restart, "firewall")
		case filter != nil:
			changed := !reflect.DeepEqual(c.opts.Firewall, filter)
			if changed {
				filterErr = node.ApplyFirewall(*filter)
				if filterErr == nil {
					c.opts.Firewall = filter
				}
			}
			record("firewall", changed, filterErr)
		}
		policy, err := next.PathPolicy.parse()
		active := &c.opts.PathPolicy
		changed := err == nil && (active.Default != policy.Default || !maps.Equal(active.Peers, policy.Peers))
		if changed {
			err = node.ApplyPathPolicy(policy)
			if err == nil {
				*active = policy
			}
		}
		record("path_policy", changed, err)
		trustChanged, err = r.load(next)
		record("trust", trustChanged, err)
	}
	// A replacement may be incomplete while an unrelated denial must take effect.
	set, err := c.PKI.load(profile)
	if err == nil && profile != nil {
		// A portable replacement must also be usable on the next cold start.
		err = c.checkAdvertisements(set.identity)
	}
	auth := &c.opts.Auth
	active := &auth.Certificates
	switch {
	case err != nil:
		record("credentials", false, err)
	case !set.root.Equal(auth.RootCA):
		if !slices.Contains(report.Restart, "pki.root_ca") {
			report.Restart = append(report.Restart, "pki.root_ca")
		}
	case !set.cluster.Equal(auth.ClusterCA):
		report.Restart = append(report.Restart, "pki.cluster_ca")
	case set.identity.ID != node.ID() || set.identity.Addresses != node.Addresses():
		report.Restart = append(report.Restart, "pki.identity")
	case slices.EqualFunc(active.Node.Certificate, set.Node.Certificate, bytes.Equal) && slices.EqualFunc(active.Grant, set.Grant, bytes.Equal):
		record("credentials", false, nil)
	default:
		err = node.ReloadCertificates(ctx, set.LocalCertificates)
		record("credentials", true, err)
		if err == nil {
			*active = set.LocalCertificates
			record("trust.policy", trustChanged, nil)
			return report
		}
	}
	record("trust.policy", trustChanged, node.Revalidate(ctx))
	return report
}
