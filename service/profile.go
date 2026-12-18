package service

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/netip"
	"runtime"
	"time"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/firewall"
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
}

// ProfileInfo describes the validated deployment without the private key.
type ProfileInfo struct {
	Mode                      string
	Forwards                  []ForwardRule
	Member                    pki.Identity
	Root, Cluster             string
	NodeExpires, GrantExpires time.Time
	Entrypoints               []string
	AnycastIPs                []netip.Addr
	Advertise                 []netip.Prefix
	Relay                     bool
	Routes                    []netip.Prefix
	Imports                   waysplice.ImportedRoutes
	MTU                       uint32
	Firewall                  *firewall.Config
}

func (c *settings) configureProfile(p *Profile, external bool) error {
	if c.Management || len(c.Trust.DenyCertificates) > 0 {
		return errors.New("profiles cannot set management or file deny lists")
	}
	if c.Transport.Interface != "" || c.Transport.SocketMark != 0 || c.Interface.RouteTable != 0 || c.Interface.Name != "" {
		return errors.New("interface names, marks and routing tables are managed by the host")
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
	if external || (runtime.GOOS != "linux" && runtime.GOOS != "windows") {
		c.Interface.Mode = "external"
	}
	if runtime.GOOS == "linux" && !external {
		c.Interface.RouteTable = 31842
		c.policyMark = 0x5753
		c.Transport.SocketMark = c.policyMark
	}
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
		Entrypoints: c.StaticPeers, AnycastIPs: node.LocalAnycastIPs(),
		Advertise: c.Routes.Advertise, Relay: c.Relay,
		Routes:  node.InterfacePrefixes(waysplice.RouteTable{}),
		Imports: c.Routes.Accept, MTU: mtu, Firewall: c.opts.Firewall,
	}
	return info, context.Cause(ctx)
}
