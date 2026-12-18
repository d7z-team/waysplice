package platform

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/client/internal/i18n"
	"gopkg.d7z.net/waysplice/client/internal/profile"
	"gopkg.d7z.net/waysplice/service"
	"gopkg.d7z.net/waysplice/service/localapi"
)

// Profile and DNS are supplied once at startup. A live replacement only
// carries the public certificates and reuses the active private key.
type Request struct {
	Profile     *service.Profile `json:",omitempty"`
	DNS         *profile.DNS     `json:",omitempty"`
	Node, Grant []byte           `json:",omitempty"`
	IP          netip.Addr
}

type Result struct {
	Snapshot   localapi.Snapshot
	Paths      []waysplice.PathStatus
	Error      *i18n.Problem
	Recovering bool
}

// The host chooses the execution boundary before reading any client input.
type host struct {
	mode    string
	options service.Options
	changes <-chan struct{}
	active  *service.Profile
	svc     *service.Service
	ended   <-chan error
	retry   <-chan time.Time
	dns     profile.DNS
}

func (h *host) stop() {
	if h.svc != nil {
		_ = h.svc.Close()
		h.svc, h.ended = nil, nil
	}
}

func (h *host) retryUplink() {
	h.stop()
	h.retry = time.After(time.Second)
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
	if errors.Is(err, service.ErrInterfaceUnavailable) {
		h.retryUplink()
		return nil
	}
	if err != nil {
		return err
	}
	done := make(chan error, 1)
	h.svc, h.ended = svc, done
	go func() { done <- svc.Wait() }()
	return nil
}

// Preserve the last accepted credentials for recovery if validation fails.
func (h *host) replaceCertificates(ctx context.Context, req Request) error {
	if h.svc == nil {
		return service.ErrInterfaceUnavailable
	}
	previous := h.active
	next := *previous
	next.Node, next.Grant = req.Node, req.Grant
	h.active = &next
	report, err := h.svc.Reload(ctx)
	if err == nil && (len(report.Failed) > 0 || len(report.Restart) > 0) {
		err = fmt.Errorf("reload failed %v, restart %v", report.Failed, report.Restart)
	}
	if err != nil {
		h.active = previous
	}
	return err
}

// serve serializes changes to the deployment with link recovery and queries.
func (h *host) serve(ctx context.Context, requests <-chan Request, reply func(Result) error) error {
	defer h.stop()
	var failure error
	for {
		var req Request
		select {
		case <-ctx.Done():
			return nil
		case _, ok := <-h.changes:
			if !ok {
				h.changes = nil
			} else if h.svc != nil {
				h.retryUplink()
			}
			continue
		case err := <-h.ended:
			h.svc, h.ended = nil, nil
			if errors.Is(err, service.ErrInterfaceUnavailable) {
				h.retryUplink()
			} else {
				failure = err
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
		if e := reply(out); e != nil {
			return e
		}
		if h.svc == nil && h.retry == nil {
			return err
		}
	}
}

func (h *host) handleRequest(ctx context.Context, req Request) (Result, error) {
	var err error
	switch {
	case h.active == nil:
		if req.Profile == nil || req.Profile.Mode != h.mode ||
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
	case req.Node != nil || req.Grant != nil:
		err = h.replaceCertificates(ctx, req)
	}
	if err != nil || h.svc == nil {
		return Result{}, err
	}
	var out Result
	out.Snapshot, err = h.svc.Status(ctx, req.IP)
	if err == nil {
		out.Paths, err = h.svc.Paths(ctx)
	}
	// A poll can see the uplink failure before Wait returns.
	if errors.Is(err, service.ErrInterfaceUnavailable) {
		h.retryUplink()
		out, err = Result{}, nil
	}
	return out, err
}
