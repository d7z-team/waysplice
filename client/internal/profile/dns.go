package profile

import (
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"gopkg.d7z.net/waysplice/client/internal/i18n"
)

// DNS is a client override and is excluded from single-node deployments.
type DNS struct {
	Servers []string
	Search  []string `yaml:",omitempty"`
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
