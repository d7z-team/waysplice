package service

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"runtime"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/internal/limits"
	"gopkg.d7z.net/waysplice/pki"

	"go.yaml.in/yaml/v3"
)

type config struct {
	logger *log.Logger
	*settings
	host        Options
	checkUplink func() error
	cluster     pki.Cluster
	identity    pki.Identity
	opts        waysplice.Options
	bindings    []forwardBinding
	listeners   []waysplice.Endpoint
}

// Read the profile once so settings and credentials always come from the same
// snapshot. Standalone YAML can reload separate credentials even if parsing fails.
func (opts Options) readSettings(path string) (*settings, *Profile, error) {
	var profile *Profile
	var c *settings
	var err error
	if opts.Profile != nil {
		profile = opts.Profile()
		if profile == nil {
			return nil, nil, errors.New("missing profile")
		}
		if err := limits.Profile.Check(profile.size()); err != nil {
			return nil, nil, err
		}
		c, err = profile.effectiveSettings()
	} else {
		c, err = readSettingsFile(path)
	}
	if err != nil {
		return nil, profile, err
	}
	if c.Interface.Mode == ModeVPN {
		if c.Interface.Name != "" || c.Interface.RouteTable != 0 || c.Transport.SocketMark != 0 || c.Transport.Interface != "" {
			return nil, profile, errors.New("vpn manages the interface, route table and socket policy")
		}
		c.vpn = true
		c.Interface.Mode = "external"
		if opts.OpenInterface == nil {
			switch runtime.GOOS {
			case "darwin", "windows":
				c.Interface.Mode = "tun"
			case "linux":
				c.Interface.Mode = "tun"
				c.Interface.RouteTable = 31842
				c.policyMark = 0x5753
				c.Transport.SocketMark = c.policyMark
			}
		}
	}
	return c, profile, nil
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
	auth := &c.opts.Auth
	auth.RootCA, auth.ClusterCA = set.root, set.cluster
	c.identity = set.identity
	auth.Certificates = set.LocalCertificates
	c.cluster, err = pki.ReadClusterCA(auth.ClusterCA)
	if err != nil {
		return nil, err
	}
	if err := c.configure(profile); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *config) configure(profile *Profile) error {
	var err error
	c.opts.MaxSessions = c.MaxSessions
	c.opts.MaxCircuits = cmp.Or(c.MaxCircuits, waysplice.DefaultMaxCircuits)
	c.opts.InboundCircuitLimits.Default = cmp.Or(c.CircuitsPerNeighbor, c.opts.MaxCircuits/2+c.opts.MaxCircuits%2)
	c.opts.Topology, err = c.topology(c.identity)
	if err != nil {
		return err
	}
	if c.opts.Firewall, err = profile.firewall(c.settings); err != nil {
		return err
	}
	if c.opts.PathPolicy, err = profile.pathPolicy(c.settings); err != nil {
		return fmt.Errorf("path_policy: %w", err)
	}
	c.Firewall, c.PathPolicy = yaml.Node{}, yaml.Node{}
	if err := c.prepareTransport(); err != nil {
		return err
	}
	if c.bindings, err = parseForwardBindings(c.Forwards, c.identity.Addresses, c.AnycastIPs); err != nil {
		return err
	}
	return nil
}
