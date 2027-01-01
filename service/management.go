package service

import (
	"cmp"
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

// QueryTopology collects the running node's authorized cluster view.
func (s *Service) QueryTopology(ctx context.Context) (waysplice.TopologySnapshot, error) {
	if err := s.checkManagementContext(ctx); err != nil {
		return waysplice.TopologySnapshot{}, err
	}
	return s.node.QueryTopology(ctx)
}

// SetRelayDraining applies [waysplice.Node.SetTransitDraining] and returns the relay status.
func (s *Service) SetRelayDraining(ctx context.Context, enabled bool) (waysplice.RelayStatus, error) {
	if err := s.checkManagementContext(ctx); err != nil {
		return waysplice.RelayStatus{}, err
	}
	if err := s.node.SetTransitDraining(enabled); err != nil {
		return waysplice.RelayStatus{}, err
	}
	return s.node.RelayStatus(), nil
}

// Status returns local node diagnostics.
func (s *Service) Status(ctx context.Context) (localapi.Snapshot, error) {
	if err := s.checkManagementContext(ctx); err != nil {
		return localapi.Snapshot{}, err
	}
	node := s.node
	snapshot := localapi.Snapshot{
		Node: node.ControlStatus(), Addresses: node.Addresses(), Relay: node.RelayStatus(),
		Exits: node.DefaultRoutes(), Traffic: node.PortStats(),
		Advertised: node.AdvertisedEndpoints(), Listeners: slices.Clone(s.config.listeners),
		Revocations: s.revocations(), Forwards: slices.Clone(s.forwards),
	}
	snapshot.DirectNeighbors, snapshot.DirectPaths, snapshot.RelayPaths = node.PathCounts()
	return snapshot, nil
}

// Routes returns the running configuration and current default gateway counts.
func (s *Service) Routes(ctx context.Context) (localapi.Routes, error) {
	if err := s.checkManagementContext(ctx); err != nil {
		return localapi.Routes{}, err
	}
	v4, v6 := s.node.Cluster().MemberPrefixes()
	return localapi.Routes{
		Members: []netip.Prefix{v4, v6}, Anycast: s.node.LocalAnycastIPs(),
		Advertise: slices.Clone(s.config.Routes.Advertise), Accept: slices.Clone(s.config.Routes.Accept),
		Exits: s.node.DefaultRoutes(),
	}, nil
}

var errInvalidIP = errors.New("expected a native IPv4 or IPv6 address without a zone")

// Lookup inspects a destination without initiating discovery or opening a path.
func (s *Service) Lookup(ctx context.Context, ip netip.Addr) (*localapi.Destination, error) {
	if !ip.IsValid() || ip.Is4In6() || ip.Zone() != "" {
		return nil, errInvalidIP
	}
	if err := s.checkManagementContext(ctx); err != nil {
		return nil, err
	}
	node := s.node
	snapshot := node.InspectDestination(ip)
	d := &localapi.Destination{
		IP: ip, Observations: snapshot.Observations, Paths: snapshot.Paths,
		LastLookupFailure: snapshot.LastLookupFailure,
	}
	cluster := node.Cluster()
	v4, _ := cluster.MemberPrefixes()
	switch {
	case ip.IsMulticast():
		d.Kind = "multicast"
	case ip == netip.AddrFrom4([4]byte{255, 255, 255, 255}) || ip == pki.Broadcast(v4):
		d.Kind = "broadcast"
	case cluster.ValidAnycast(ip):
		d.Kind = "anycast"
	case cluster.ValidPrimary(ip):
		d.Kind = "primary"
		if snapshot.Owner != (waysplice.PeerID{}) {
			d.Owner = &snapshot.Owner
			d.Local = snapshot.Owner == node.ID()
		}
	case cluster.Contains(ip) || ip.IsUnspecified() || ip.IsLoopback():
		d.Kind = "reserved"
	default:
		d.Kind = "downstream"
		if snapshot.Route.Prefix.IsValid() {
			d.Route = &snapshot.Route
		}
		if snapshot.Gateway != (waysplice.PeerID{}) {
			d.Gateway = &snapshot.Gateway
		}
	}
	for _, o := range d.Observations {
		if o.RouteState != "" {
			d.Candidates = append(d.Candidates, o.Peer)
		}
	}
	if peer := cmp.Or(d.Owner, d.Gateway); peer != nil && !d.Local {
		configured, effective := node.PeerPathPolicy(*peer)
		d.PathPolicy = pathPolicyStatus(*peer, configured, effective)
		for i := range d.Paths {
			if p := &d.Paths[i]; p.Peer == *peer && p.Active {
				d.Path = &p.PathStatus
				break
			}
		}
	} else if !d.Local && (d.Kind == "primary" || snapshot.Route.Via.IsValid()) {
		d.PathPolicy = pathPolicyStatus(node.PeerPathPolicyByIP(cmp.Or(snapshot.Route.Via, ip)))
	}
	return d, nil
}

func pathPolicyStatus(peer waysplice.PeerID, configured, effective waysplice.PathMode) *localapi.PathPolicy {
	status := &localapi.PathPolicy{Configured: configured.String()}
	if peer != (waysplice.PeerID{}) {
		status.Effective = effective.String()
	}
	return status
}

func writeManagementJSON(w http.ResponseWriter, v any, err error) {
	if err != nil {
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func managementHandler[T any](call func(context.Context) (T, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		v, err := call(r.Context())
		writeManagementJSON(w, v, err)
	}
}

func (s *Service) serveHTTP(l net.Listener) error {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /status", managementHandler(s.Status))
	mux.HandleFunc("GET /paths", managementHandler(s.Paths))
	mux.HandleFunc("GET /routes", managementHandler(s.Routes))
	mux.HandleFunc("POST /topology", func(w http.ResponseWriter, r *http.Request) {
		// Collection can use the entire 30s default write timeout.
		if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(time.Minute)); err != nil {
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
		snapshot, err := s.QueryTopology(r.Context())
		if errors.Is(err, waysplice.ErrTopologyDenied) {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		writeManagementJSON(w, snapshot, err)
	})
	mux.HandleFunc("GET /lookup", func(w http.ResponseWriter, r *http.Request) {
		ip, _ := netip.ParseAddr(r.URL.Query().Get("ip"))
		v, err := s.Lookup(r.Context(), ip)
		if errors.Is(err, errInvalidIP) {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		writeManagementJSON(w, v, err)
	})
	mux.HandleFunc("POST /traceroute", s.serveTraceroute)
	mux.HandleFunc("POST /reload", managementHandler(s.Reload))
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
		writeManagementJSON(w, v, nil)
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
