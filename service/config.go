package service

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/pki"
	"gopkg.d7z.net/waysplice/service/localapi"

	"go.yaml.in/yaml/v3"
)

type config struct {
	logger *log.Logger
	*settings
	host              Options
	checkUplink       func() error
	sampleUplink      func(bool) uplinkRoute
	cluster           pki.Cluster
	clusterTemplate   bool
	identity          pki.Identity
	opts              waysplice.Options
	forwardBindings   []forwardBinding
	listeners         []waysplice.Endpoint
	skippedUDP        netip.AddrPort
	transportBindings []transportBinding
	servers           []transportServer
}

// Read the profile once so settings and credentials always come from the same
// snapshot. Standalone YAML can reload separate credentials even if parsing fails.
func (opts Options) readSettings(path string) (*settings, *Profile, error) {
	var profile *Profile
	var c *settings
	var err error
	if opts.Profile != nil {
		profile = opts.Profile()
		c, err = profile.effectiveSettings()
	} else {
		c, err = readSettingsFile(path)
	}
	if err != nil {
		return nil, profile, err
	}
	c.socketPath = opts.SocketPath
	if c.socketPath == "" && profile == nil {
		enabled := opts.DefaultManagement
		if c.Management != nil {
			enabled = *c.Management
		}
		if enabled {
			c.socketPath = localapi.DefaultSocket()
		}
	}
	return c, profile, c.resolveVPN(opts)
}

func (c *settings) resolveVPN(opts Options) error {
	if c.Interface.Mode != ModeVPN {
		return nil
	}
	if c.Interface.Name != "" || c.Interface.RouteTable != 0 || c.Transport.SocketMark != 0 || c.Transport.Interface != "" {
		return errors.New("vpn manages the interface, route table and socket policy")
	}
	c.vpn = true
	c.Interface.Mode = "external"
	if opts.OpenInterface != nil {
		return nil
	}
	switch runtime.GOOS {
	case "darwin", "windows":
		c.Interface.Mode = "tun"
	case "linux":
		c.Interface.Mode = "tun"
		c.Interface.RouteTable = 31842
		c.policyMark = 0x5753
		c.Transport.SocketMark = c.policyMark
	}
	return nil
}

func readSettingsFile(path string) (*settings, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(abs)
	if err != nil {
		return nil, err
	}
	defer f.Close() //nolint:errcheck // Input only.
	return decodeSettings(abs, f)
}

func loadConfig(path string, opts Options) (*config, error) {
	file, profile, err := opts.readSettings(path)
	if err != nil {
		return nil, err
	}
	c := &config{settings: file, host: opts, logger: log.New(cmp.Or(opts.Diagnostics, io.Discard), "", 0)}
	set, err := c.loadCredentials(profile, opts.KeyPassword)
	if err != nil {
		return nil, err
	}
	if err := set.checkClusterCA(); err != nil {
		return nil, err
	}
	c.identity, c.cluster = set.identity, set.cluster
	if err := c.configure(profile, &set); err != nil {
		return nil, err
	}
	if err := c.prepareTransport(c.forwardBindings); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *config) configure(profile *Profile, set *deploymentCredentials) error {
	var err error
	c.opts.Auth.RootCA, c.opts.Auth.ClusterCA = set.rootCA, set.clusterCA
	c.opts.Auth.Certificates = set.LocalCertificates
	c.opts.MaxSessions = c.MaxSessions
	c.opts.MaxCircuits = cmp.Or(c.MaxCircuits, waysplice.DefaultMaxCircuits)
	c.opts.InboundCircuitLimits.Default = cmp.Or(c.CircuitsPerNeighbor, c.DefaultPerNeighbor())
	if c.opts.PathPolicy, err = profile.pathPolicy(c.settings); err != nil {
		return fmt.Errorf("path_policy: %w", err)
	}
	if c.clusterTemplate {
		c.identity.ID[0] = 1
		if c.identity.ID == c.UpstreamPeer {
			c.identity.ID[0]++
		}
		c.identity.Addresses = templateAddresses(c.cluster, c.Forwards, c.Routes.Accept, c.opts.PathPolicy, c.KeepalivePeers)
	} else if err := c.checkAdvertisements(c.identity); err != nil {
		return err
	}
	c.opts.Topology, err = c.topology(c.identity)
	if err != nil {
		return err
	}
	if c.opts.Firewall, err = profile.firewall(c.settings); err != nil {
		return err
	}
	c.Firewall, c.PathPolicy = yaml.Node{}, yaml.Node{}
	c.forwardBindings, err = parseForwardBindings(c.Forwards, c.identity.Addresses, c.AnycastIPs)
	return err
}
