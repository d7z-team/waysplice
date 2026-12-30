package netlisten

import (
	"errors"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"golang.org/x/net/idna"
)

// WebSocket keeps the exact configured contact alongside its normalized
// URL. IP is invalid for names that need resolving on each dial.
type WebSocket struct {
	Raw string
	*url.URL
	IP         netip.Addr
	PortNumber uint16
}

// ParseWebSocket validates a static contact or a local ws listener.
// The returned URL has an explicit port and an absolute HTTP path.
func ParseWebSocket(raw string, listen bool) (*WebSocket, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || strings.ContainsAny(raw, "?#\r\n\t ") || strings.HasSuffix(u.Host, ":") ||
		u.Scheme != "ws" && (listen || u.Scheme != "wss") {
		return nil, errors.New("expected a WebSocket URL with a host and path")
	}
	host, port := u.Hostname(), u.Port()
	if strings.Contains(host, ":") != strings.HasPrefix(u.Host, "[") {
		return nil, errors.New("expected brackets around an IPv6 literal")
	}
	if listen && port == "" {
		return nil, errors.New("ws listener requires an IP and port")
	}
	if port == "" {
		port = "80"
		if u.Scheme == "wss" {
			port = "443"
		}
	}
	number, err := strconv.ParseUint(port, 10, 16)
	if err != nil || !listen && number == 0 {
		return nil, errors.New("invalid WebSocket port")
	}
	ip, err := netip.ParseAddr(host)
	if err == nil {
		if ip.Is4In6() || ip.IsMulticast() || ip == netip.AddrFrom4([4]byte{255, 255, 255, 255}) || !listen && ip.IsUnspecified() {
			return nil, errors.New("invalid WebSocket IP")
		}
		host = ip.String()
	} else {
		if listen || strings.HasPrefix(u.Host, "[") {
			return nil, errors.New("expected a numeric IP for ws listener")
		}
		host, err = idna.Lookup.ToASCII(host)
		if err != nil || host == "" || strings.Contains(host, "..") || strings.HasPrefix(host, ".") {
			return nil, errors.New("invalid WebSocket hostname")
		}
	}
	u.Host = net.JoinHostPort(host, strconv.Itoa(int(number)))
	if u.Path == "" {
		u.Path = "/"
	}
	return &WebSocket{Raw: raw, URL: u, IP: ip, PortNumber: uint16(number)}, nil
}
