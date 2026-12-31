package localapi

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/internal/localsocket"
)

// Package builds can set defaultSocketPath with a linker flag.
var defaultSocketPath string

const topologyPath = "/topology"

// DefaultSocket returns the build's configured socket or the current user's management socket.
func DefaultSocket() string {
	if defaultSocketPath != "" {
		return defaultSocketPath
	}
	dir := os.Getenv("XDG_RUNTIME_DIR")
	if !filepath.IsAbs(dir) {
		dir = filepath.Join(os.TempDir(), fmt.Sprintf("waysplice-%d", os.Geteuid()))
	}
	return filepath.Join(dir, "waysplice.sock")
}

// Client manages a running service on a private Unix socket.
// The zero value uses DefaultSocket. A Client is safe for concurrent use.
type Client struct{ SocketPath string }

func (c Client) request(ctx context.Context, method, resource, body string, read func(*json.Decoder) error) error {
	path := cmp.Or(c.SocketPath, DefaultSocket())
	if err := localsocket.CheckDir(path, false); err != nil {
		return fmt.Errorf("management %s: %w", path, err)
	}
	tr := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", path)
	}}
	client := http.Client{Transport: tr, Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if resource == topologyPath {
		client.Timeout = time.Minute
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://localhost"+resource, strings.NewReader(body))
	if err != nil {
		return err
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("management %s: %w", path, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		if resource == topologyPath && resp.StatusCode == http.StatusForbidden {
			return fmt.Errorf("management %s: %s: %w", path, resp.Status, waysplice.ErrTopologyDenied)
		}
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("management %s: %s: %s", path, resp.Status, strings.TrimSpace(string(msg)))
	}
	return read(json.NewDecoder(resp.Body))
}

func requestJSON[T any](ctx context.Context, c Client, method, resource, body string) (T, error) {
	var result T
	err := c.request(ctx, method, resource, body, func(d *json.Decoder) error { return d.Decode(&result) })
	return result, err
}

// Status returns local node diagnostics.
func (c Client) Status(ctx context.Context) (Snapshot, error) {
	return requestJSON[Snapshot](ctx, c, http.MethodGet, "/status", "")
}

// Paths lists established paths.
func (c Client) Paths(ctx context.Context) ([]waysplice.PathStatus, error) {
	return requestJSON[[]waysplice.PathStatus](ctx, c, http.MethodGet, "/paths", "")
}

// QueryTopology starts one authorized collection over existing mesh connections.
func (c Client) QueryTopology(ctx context.Context) (waysplice.TopologySnapshot, error) {
	return requestJSON[waysplice.TopologySnapshot](ctx, c, http.MethodPost, topologyPath, "")
}

// Routes returns local announcements, imports and default gateway availability.
func (c Client) Routes(ctx context.Context) (Routes, error) {
	return requestJSON[Routes](ctx, c, http.MethodGet, "/routes", "")
}

// Lookup queries local observations without initiating discovery.
func (c Client) Lookup(ctx context.Context, ip netip.Addr) (*Destination, error) {
	return requestJSON[*Destination](ctx, c, http.MethodGet, "/lookup?ip="+url.QueryEscape(ip.String()), "")
}

// Traceroute yields the authenticated path to a remote member's primary IP,
// then physical hops to the peer or its first relay. It stops on cancellation
// and returns errors from the service or yield directly.
func (c Client) Traceroute(ctx context.Context, ip netip.Addr, yield func(TraceEvent) error) error {
	return c.request(ctx, http.MethodPost, "/traceroute?ip="+url.QueryEscape(ip.String()), "", func(d *json.Decoder) error {
		for {
			var event TraceEvent
			if err := d.Decode(&event); err == io.EOF {
				return nil
			} else if err != nil {
				return err
			}
			if event.Error != "" {
				return errors.New(event.Error)
			}
			if event.Path == nil && event.Hop == nil {
				return errors.New("invalid traceroute event")
			}
			if err := yield(event); err != nil {
				return err
			}
		}
	})
}

// Reload requests a configuration reload. Check Report.Failed and Report.Restart even on success.
func (c Client) Reload(ctx context.Context) (Report, error) {
	return requestJSON[Report](ctx, c, http.MethodPost, "/reload", "")
}

// SetRelayDraining requests [waysplice.Node.SetTransitDraining] on the running node.
func (c Client) SetRelayDraining(ctx context.Context, enabled bool) (waysplice.RelayStatus, error) {
	return requestJSON[waysplice.RelayStatus](ctx, c, http.MethodPut, "/relay/drain", `{"enabled":`+strconv.FormatBool(enabled)+"}")
}
