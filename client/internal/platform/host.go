package platform

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/client/internal/i18n"
	"gopkg.d7z.net/waysplice/client/internal/profile"
	"gopkg.d7z.net/waysplice/firewall"
	"gopkg.d7z.net/waysplice/service"
	"gopkg.d7z.net/waysplice/service/localapi"
)

const (
	QueryTopology = "query"
	pollTopology  = "poll"
)

// Live updates carry one public policy or certificate pair, never a full profile.
type Request struct {
	Topology    string           `json:",omitempty"`
	Profile     *service.Profile `json:",omitempty"`
	DNS         *profile.DNS     `json:",omitempty"`
	Node, Grant []byte           `json:",omitempty"`
	IP          netip.Addr
	Firewall    *firewall.Config      `json:",omitempty"`
	Paths       *waysplice.PathPolicy `json:",omitempty"`
}

// LiveUpdate builds the same narrow request for applying an edit and rolling it back.
func LiveUpdate(change profile.Change, r profile.Record) (Request, bool) {
	switch change {
	case profile.ApplyFirewall:
		return Request{Firewall: new(r.Firewall())}, true
	case profile.ApplyPaths:
		return Request{Paths: new(r.Paths())}, true
	case profile.ReplaceCertificates:
		return Request{Node: r.Profile.Node, Grant: r.Profile.Grant}, true
	default:
		return Request{}, false
	}
}

type Result struct {
	Topology        *waysplice.TopologySnapshot `json:",omitempty"`
	TopologyPending bool                        `json:",omitempty"`
	Snapshot        localapi.Snapshot
	Destination     *localapi.Destination
	Paths           []waysplice.PathStatus
	Error           *i18n.Problem
	Recovering      bool
}

// The host chooses the execution boundary before reading any client input.
type host struct {
	topology <-chan Result
	mode     string
	options  service.Options
	changes  <-chan struct{}
	active   *service.Profile
	svc      *service.Service
	retry    <-chan time.Time
	dns      profile.DNS
}

func (h *host) stop() error {
	h.topology = nil
	if h.svc == nil {
		return nil
	}
	err := h.svc.Close()
	h.svc = nil
	if errors.Is(err, service.ErrDeviceCleanup) {
		return err
	}
	return nil
}

func (h *host) retryUplink() error {
	if err := h.stop(); err != nil {
		return err
	}
	h.retry = time.After(time.Second)
	return nil
}

func (h *host) start(ctx context.Context) error {
	h.retry = nil
	opts := h.options
	opts.Profile = func() *service.Profile { return h.active }
	if h.mode == service.ModeVPN {
		if err := configureVPN(ctx, &opts, h.dns); err != nil {
			return err
		}
	}
	svc, err := service.Start(ctx, "", opts)
	if errors.Is(err, service.ErrInterfaceUnavailable) && !errors.Is(err, service.ErrDeviceCleanup) {
		return h.retryUplink()
	}
	if err != nil {
		return err
	}
	h.svc = svc
	return nil
}

func (h *host) apply(ctx context.Context, req Request) error {
	if req.IP.IsValid() {
		return i18n.Problem{Code: "error.modeMismatch"}
	}
	previous := h.active
	next := *previous
	var field string
	switch {
	case req.Node != nil || req.Grant != nil:
		if len(req.Node) == 0 || len(req.Grant) == 0 || req.Firewall != nil || req.Paths != nil {
			return i18n.Problem{Code: "error.modeMismatch"}
		}
		field = "credentials"
		next.Node, next.Grant = req.Node, req.Grant
	case req.Firewall != nil && req.Paths == nil:
		field = "firewall"
		next.Firewall = req.Firewall
	case req.Paths != nil && req.Firewall == nil:
		field = "path_policy"
		next.PathPolicy = req.Paths
	default:
		return i18n.Problem{Code: "error.modeMismatch"}
	}
	if h.svc == nil {
		return service.ErrInterfaceUnavailable
	}
	reload := func() (localapi.Report, error) {
		report, err := h.svc.Reload(ctx)
		if err == nil && (len(report.Failed) > 0 || len(report.Restart) > 0) {
			err = fmt.Errorf("reload failed %v, restart %v", report.Failed, report.Restart)
		}
		return report, err
	}
	h.active = &next
	h.topology = nil
	report, err := reload()
	if err == nil {
		return nil
	}
	h.active = previous
	// A policy can take effect even if another part of revalidation fails.
	if slices.Contains(report.Applied, field) {
		if _, restoreErr := reload(); restoreErr != nil {
			return errors.Join(err, i18n.Problem{Code: "error.restore"}, restoreErr, h.stop())
		}
	}
	return err
}

// serve serializes changes to the deployment with link recovery and queries.
func (h *host) serve(ctx context.Context, requests <-chan Request, reply func(Result) error) (result error) {
	defer func() {
		if err := h.stop(); err != nil {
			result = errors.Join(result, err)
		}
	}()
	var failure error
	for {
		var done <-chan struct{}
		if h.svc != nil {
			done = h.svc.Done()
		}
		var req Request
		select {
		case <-ctx.Done():
			if errors.Is(failure, service.ErrDeviceCleanup) {
				return failure
			}
			return nil
		case _, ok := <-h.changes:
			if !ok {
				h.changes = nil
			} else if h.svc != nil {
				failure = h.retryUplink()
			}
			continue
		case <-done:
			failure = h.svc.Wait()
			h.svc = nil
			h.topology = nil
			if errors.Is(failure, service.ErrInterfaceUnavailable) && !errors.Is(failure, service.ErrDeviceCleanup) {
				failure = h.retryUplink()
			}
			continue
		case <-h.retry:
			failure = h.start(ctx)
			continue
		case req = <-requests:
		}

		var out Result
		err := failure
		if err == nil {
			out, err = h.handleRequest(ctx, req)
		}
		if err != nil {
			problem := i18n.Describe(err)
			out.Error = &problem
		}
		out.Recovering = h.retry != nil
		if replyErr := reply(out); replyErr != nil {
			return errors.Join(err, replyErr)
		}
		if h.svc == nil && h.retry == nil {
			return err
		}
	}
}

func (h *host) handleRequest(ctx context.Context, req Request) (Result, error) {
	var err error
	mutating := req.Firewall != nil || req.Paths != nil || req.Node != nil || req.Grant != nil
	switch {
	case req.Topology != "":
		if req.IP.IsValid() || req.Profile != nil || req.DNS != nil || mutating {
			return Result{}, i18n.Problem{Code: "error.modeMismatch"}
		}
		return h.queryTopology(ctx, req.Topology)
	case h.active == nil:
		if req.Profile == nil || req.Profile.Mode != h.mode || req.IP.IsValid() || mutating ||
			h.mode == service.ModeVPN && len(req.Profile.Forwards) > 0 ||
			h.mode == service.ModeForward && req.DNS != nil {
			return Result{}, i18n.Problem{Code: "error.modeMismatch"}
		}
		h.active = req.Profile
		if req.DNS != nil {
			h.dns = *req.DNS
		}
		err = h.start(ctx)
	case req.Profile != nil || req.DNS != nil:
		return Result{}, i18n.Problem{Code: "error.reconnect"}
	case mutating:
		err = h.apply(ctx, req)
	}
	if err != nil || h.svc == nil {
		return Result{}, err
	}
	var out Result
	out.Snapshot, err = h.svc.Status(ctx)
	if err == nil && req.IP.IsValid() {
		out.Destination, err = h.svc.Lookup(ctx, req.IP)
	}
	if err == nil {
		out.Paths, err = h.svc.Paths(ctx)
	}
	// A poll can see the uplink failure before Wait returns.
	if errors.Is(err, service.ErrInterfaceUnavailable) {
		return Result{}, h.retryUplink()
	}
	if mutating && err != nil {
		err = errors.Join(err, h.stop())
	}
	return out, err
}

// The session polls the result separately so collecting a slow branch cannot
// delay an uplink change, policy update or normal status poll.
func (h *host) queryTopology(ctx context.Context, action string) (Result, error) {
	svc := h.svc
	if svc == nil {
		return Result{}, i18n.Problem{Code: "error.ended"}
	}
	switch action {
	case QueryTopology:
		if h.topology != nil {
			return Result{}, i18n.Problem{Code: "error.busy"}
		}
		done := make(chan Result, 1)
		h.topology = done
		go func() {
			view, err := svc.QueryTopology(ctx)
			if err != nil {
				problem := i18n.Describe(err)
				done <- Result{Error: &problem}
				return
			}
			done <- Result{Topology: &view}
		}()
	case pollTopology:
		if h.topology == nil {
			return Result{}, i18n.Problem{Code: "error.ended"}
		}
	default:
		return Result{}, i18n.Problem{Code: "error.modeMismatch"}
	}
	select {
	case r := <-h.topology:
		h.topology = nil
		if r.Topology != nil {
			status, err := svc.Status(ctx)
			if err != nil {
				return Result{}, err
			}
			if !status.Node.Ready || !status.Node.TopologyRead || status.Node.Peer != r.Topology.Observer {
				return Result{}, waysplice.ErrTopologyDenied
			}
		}
		return r, nil
	default:
		return Result{TopologyPending: true}, nil
	}
}
