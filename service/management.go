package service

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"time"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/pki"
	"gopkg.d7z.net/waysplice/service/localapi"
)

func (s *Service) checkManagementContext(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return context.Cause(s.ctx)
}

// Reload serializes credential, firewall, path policy and local trust updates.
// The context bounds the wait to start. An active reload runs under the service context.
// Inspect Failed and Restart in the report for per-setting outcomes.
func (s *Service) Reload(ctx context.Context) (localapi.Report, error) {
	select {
	case <-ctx.Done():
		return localapi.Report{}, ctx.Err()
	case <-s.ctx.Done():
		return localapi.Report{}, context.Cause(s.ctx)
	case s.reload <- struct{}{}:
	}
	defer func() { <-s.reload }()
	if err := s.checkManagementContext(ctx); err != nil {
		return localapi.Report{}, err
	}
	report := s.config.reload(s.ctx, s.node, s.trust)
	report.Revocations = s.revocations()
	s.config.logger.Printf("reload applied=%q failed=%q restart=%q ready=%t",
		report.Applied, report.Failed, report.Restart, s.node.ControlStatus().Ready)
	return report, nil
}

func (s *Service) revocations() localapi.Revocations {
	list := s.trust.active.Load()
	return localapi.Revocations{
		DeniedPeers: len(list.peers), DeniedCertificates: len(list.certificates),
		Evidence: s.node.RevocationStatus(),
	}
}

// Paths lists established paths.
func (s *Service) Paths(ctx context.Context) ([]waysplice.PathStatus, error) {
	if err := s.checkManagementContext(ctx); err != nil {
		return nil, err
	}
	return s.node.Paths(), nil
}

// SetRelayDraining controls admission of new transit circuits.
func (s *Service) SetRelayDraining(ctx context.Context, enabled bool) (waysplice.RelayStatus, error) {
	if err := s.checkManagementContext(ctx); err != nil {
		return waysplice.RelayStatus{}, err
	}
	if err := s.node.SetTransitDraining(enabled); err != nil {
		return waysplice.RelayStatus{}, err
	}
	return s.node.RelayStatus(), nil
}

// Status returns local observations. A zero address omits destination details.
func (s *Service) Status(ctx context.Context, ip netip.Addr) (localapi.Snapshot, error) {
	if ip.Is4In6() || ip.Zone() != "" {
		return localapi.Snapshot{}, errors.New("expected a mesh IPv4 or IPv6 address")
	}
	if err := s.checkManagementContext(ctx); err != nil {
		return localapi.Snapshot{}, err
	}
	node := s.node
	snapshot := localapi.Snapshot{
		Node: node.ControlStatus(), Addresses: node.Addresses(), Relay: node.RelayStatus(),
		Exits: node.DefaultRoutes(), Traffic: node.PortStats(),
		Listeners: slices.Clone(s.config.listeners), Revocations: s.revocations(), Forwards: slices.Clone(s.forwards),
	}
	snapshot.DirectNeighbors, snapshot.DirectPaths, snapshot.RelayPaths = node.PathCounts()
	if !ip.IsValid() {
		return snapshot, nil
	}
	d := &localapi.Destination{IP: ip, Observations: node.InspectIP(ip)}
	snapshot.Destination = d
	cluster := node.Cluster()
	v4, _ := cluster.MemberPrefixes()
	var peer waysplice.PeerID
	switch {
	case ip.IsMulticast():
		d.Kind = "multicast"
	case ip == netip.AddrFrom4([4]byte{255, 255, 255, 255}) || ip == pki.Broadcast(v4):
		d.Kind = "broadcast"
	case cluster.ValidAnycast(ip):
		d.Kind = "anycast"
	case cluster.ValidPrimary(ip):
		d.Kind = "primary"
		id, configured, effective := node.PeerPathPolicyByIP(ip)
		peer = id
		if id != (waysplice.PeerID{}) {
			d.Owner = &id
		}
		if id != node.ID() {
			d.PathPolicy = pathPolicyStatus(id, configured, effective)
		}
	case cluster.Contains(ip) || ip.IsUnspecified() || ip.IsLoopback():
		d.Kind = "reserved"
	default:
		d.Kind = "downstream"
		rule, id := node.DownstreamGateway(ip)
		if rule.Prefix.IsValid() {
			d.Route = &rule
		}
		if id != (waysplice.PeerID{}) {
			peer = id
			d.Gateway = &id
			configured, effective := node.PeerPathPolicy(id)
			d.PathPolicy = pathPolicyStatus(id, configured, effective)
		} else if rule.Via.IsValid() {
			id, configured, effective := node.PeerPathPolicyByIP(rule.Via)
			d.PathPolicy = pathPolicyStatus(id, configured, effective)
		}
	}
	if peer != (waysplice.PeerID{}) {
		if p, ok := node.PreferredPath(peer); ok {
			d.Path = &p
		}
	}
	return snapshot, nil
}

func pathPolicyStatus(peer waysplice.PeerID, configured, effective waysplice.PathMode) *localapi.PathPolicy {
	status := &localapi.PathPolicy{Configured: configured.String()}
	if peer != (waysplice.PeerID{}) {
		status.Effective = effective.String()
	}
	return status
}

func (s *Service) serveHTTP(l net.Listener) error {
	mux := http.NewServeMux()
	respond := func(w http.ResponseWriter, v any, err error) {
		if err != nil {
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	mux.HandleFunc("GET /status", func(w http.ResponseWriter, r *http.Request) {
		var ip netip.Addr
		if raw := r.URL.Query().Get("ip"); raw != "" {
			var err error
			ip, err = netip.ParseAddr(raw)
			if err != nil || ip.Is4In6() || ip.Zone() != "" {
				http.Error(w, "expected a mesh IPv4 or IPv6 address", http.StatusBadRequest)
				return
			}
		}
		v, err := s.Status(r.Context(), ip)
		respond(w, v, err)
	})
	mux.HandleFunc("GET /paths", func(w http.ResponseWriter, r *http.Request) { v, err := s.Paths(r.Context()); respond(w, v, err) })
	mux.HandleFunc("POST /reload", func(w http.ResponseWriter, r *http.Request) {
		v, err := s.Reload(r.Context())
		respond(w, v, err)
	})
	mux.HandleFunc("PUT /relay/drain", func(w http.ResponseWriter, r *http.Request) {
		var input struct {
			Enabled *bool `json:"enabled"`
		}
		d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024))
		d.DisallowUnknownFields()
		if d.Decode(&input) != nil || input.Enabled == nil || d.Decode(new(any)) != io.EOF {
			http.Error(w, "expected enabled boolean", http.StatusBadRequest)
			return
		}
		v, err := s.SetRelayDraining(r.Context(), *input.Enabled)
		if err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		respond(w, v, nil)
	})
	srv := &http.Server{
		Handler: mux, BaseContext: func(net.Listener) context.Context { return s.ctx },
		ReadTimeout: 5 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 10 * time.Second,
	}
	stopped := make(chan struct{})
	context.AfterFunc(s.ctx, func() {
		_ = srv.Shutdown(context.Background())
		close(stopped)
	})
	err := srv.Serve(l)
	s.cancel(err)
	<-stopped
	return context.Cause(s.ctx)
}
