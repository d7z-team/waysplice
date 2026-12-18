package profile

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"gopkg.d7z.net/waysplice/service"
)

// DNS belongs to this device and is never read from a deployment archive.
type DNS struct {
	Servers []string
	Search  []string
}

func ParseDNS(servers, search string) DNS {
	split := func(r rune) bool { return r == ',' || unicode.IsSpace(r) }
	return DNS{Servers: strings.FieldsFunc(servers, split), Search: strings.FieldsFunc(search, split)}
}

var domainLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// Validate also runs in the privileged host against the actual interface routes.
func (d DNS) Validate(routes []netip.Prefix) (DNS, error) {
	var out DNS
	for _, raw := range d.Servers {
		ip, err := netip.ParseAddr(raw)
		if err != nil || !ip.IsGlobalUnicast() || ip.Is4In6() || ip.Zone() != "" {
			return DNS{}, fmt.Errorf("DNS 服务器地址无效 %q", raw)
		}
		if !slices.ContainsFunc(routes, func(p netip.Prefix) bool { return p.Contains(ip) }) {
			return DNS{}, fmt.Errorf("VPN 路由未覆盖 DNS 服务器 %s", ip)
		}
		addr := ip.String()
		if !slices.Contains(out.Servers, addr) {
			out.Servers = append(out.Servers, addr)
		}
	}
	if len(d.Search) > 0 && len(out.Servers) == 0 {
		return DNS{}, errors.New("请先填写 DNS 服务器")
	}
	for _, raw := range d.Search {
		name := strings.ToLower(strings.TrimSuffix(raw, "."))
		if len(name) > 253 || strings.Trim(name, "0123456789.") == "" {
			return DNS{}, fmt.Errorf("搜索域无效 %q", raw)
		}
		for label := range strings.SplitSeq(name, ".") {
			if !domainLabel.MatchString(label) {
				return DNS{}, fmt.Errorf("搜索域无效 %q", raw)
			}
		}
		if !slices.Contains(out.Search, name) {
			out.Search = append(out.Search, name)
		}
	}
	return out, nil
}

// RequiresReconnect compares only the active mode's settings. Credentials can
// change online and the imported network configuration is fixed for this record.
func (r Record) RequiresReconnect(next Record) bool {
	if r.Profile.Mode != next.Profile.Mode {
		return true
	}
	if next.Profile.Mode == service.ModeForward {
		return !slices.Equal(r.Profile.Forwards, next.Profile.Forwards)
	}
	return !slices.Equal(r.DNS.Servers, next.DNS.Servers) || !slices.Equal(r.DNS.Search, next.DNS.Search)
}

// Deployment excludes dormant forwarding targets from the privileged channel.
func (r Record) Deployment() *service.Profile {
	p := r.Profile
	if p.Mode == service.ModeVPN {
		p.Forwards = nil
	}
	return &p
}

func (r *Record) Inspect(ctx context.Context) error {
	info, err := service.InspectProfile(ctx, r.Deployment())
	if err != nil {
		return err
	}
	if r.Profile.Mode == "" {
		r.Profile.Mode, r.Profile.Forwards = info.Mode, info.Forwards
	}
	if info.Mode == service.ModeVPN {
		dns, e := r.DNS.Validate(info.Routes)
		if e != nil {
			return e
		}
		r.DNS = dns
	}
	r.Info = info
	return nil
}
