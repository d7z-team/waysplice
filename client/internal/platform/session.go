// Package platform owns one network session independently of the visible window.
package platform

import (
	"context"
	"errors"
	"time"

	"gopkg.d7z.net/waysplice/client/internal/i18n"
	"gopkg.d7z.net/waysplice/client/internal/profile"
	"gopkg.d7z.net/waysplice/service"
)

type State string

const (
	Idle         State = "idle"
	Permission   State = "permission"
	Connecting   State = "connecting"
	Waiting      State = "waiting"
	Online       State = "online"
	Recovering   State = "recovering"
	Unauthorized State = "unauthorized"
	Stopping     State = "stopping"
	Failed       State = "failed"
)

type Update struct {
	State   State
	Result  Result
	Started time.Time
}

type Command struct {
	Request
	Reply func(Result, error)
}

// PreferredPathCounts counts members with a current path, excluding standby sessions.
func (r *Result) PreferredPathCounts() (direct, relay int) {
	if !r.Snapshot.Node.Ready {
		return 0, 0
	}
	now := time.Now()
	for i := range r.Paths {
		p := &r.Paths[i]
		if !p.Active || !now.Before(p.AuthorizedUntil) {
			continue
		}
		if p.Transport == "relay" {
			relay++
		} else {
			direct++
		}
	}
	return direct, relay
}

func (u Update) next(r Result) Update {
	direct, relay := r.PreferredPathCounts()
	switch {
	case r.Recovering:
		u.State = Recovering
	case !r.Snapshot.Node.Ready:
		u.State = Unauthorized
	case direct+relay > 0:
		u.State = Online
		if u.Started.IsZero() {
			u.Started = time.Now()
		}
	case u.Started.IsZero():
		u.State = Waiting
	default:
		u.State = Recovering
	}
	u.Result = r
	return u
}

type session struct {
	name     string
	initial  Request
	commands <-chan Command
	publish  func(Update)
}

// Run owns one network until cancellation or a fatal service error.
func Run(ctx context.Context, rec profile.Record, commands <-chan Command, publish func(Update)) error {
	s := session{name: rec.Name, initial: Request{Profile: rec.Deployment()}, commands: commands, publish: publish}
	switch s.initial.Profile.Mode {
	case service.ModeVPN:
		s.initial.DNS = &rec.DNS
	case service.ModeForward:
	default:
		return i18n.Problem{Code: "error.mode"}
	}
	return s.run(ctx)
}

// poll serializes exchanges with the host. A pending topology query leaves
// status polls and live changes free to use the same channel.
func (s session) poll(ctx context.Context, exchange func(Request) (Result, error)) error {
	state := Update{State: Connecting}
	s.publish(state)
	cmd := Command{Request: s.initial}
	var pending Command
	var check <-chan time.Time
	defer func() {
		if pending.Reply != nil {
			pending.Reply(Result{}, i18n.Problem{Code: "error.ended"})
		}
	}()
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	for {
		var result Result
		var err error
		if check != nil && cmd.Topology == QueryTopology {
			result.Error = &i18n.Problem{Code: "error.busy"}
		} else {
			result, err = exchange(cmd.Request)
		}
		fatal := err != nil
		if err == nil && result.Error != nil {
			err = *result.Error
		}
		if err == nil && result.TopologyPending {
			pending = cmd
			pending.Topology = pollTopology
			check = time.After(125 * time.Millisecond)
		} else if cmd.Reply != nil {
			cmd.Reply(result, err)
		}
		if fatal || err != nil && cmd.Reply == nil && cmd.Topology == "" {
			return err
		}
		if err == nil && cmd.Topology == "" {
			state = state.next(result)
			s.publish(state)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-check:
			cmd, pending, check = pending, Command{}, nil
		case next, ok := <-s.commands:
			if !ok {
				return nil
			}
			cmd = next
		case <-tick.C:
			cmd = Command{}
		}
	}
}

// In-process sessions pass immutable requests and snapshots directly. The host
// keeps watching for link changes while the UI is between polls.
func (s session) runLocal(parent context.Context, opts service.Options, changes <-chan struct{}) (result error) {
	ctx, cancel := context.WithCancel(parent)
	requests := make(chan Request)
	results := make(chan Result)
	var hostErr error
	done := make(chan struct{})
	go func() {
		defer close(done)
		h := host{mode: s.initial.Profile.Mode, options: opts, changes: changes}
		hostErr = h.serve(ctx, requests, func(r Result) error {
			results <- r
			return nil
		})
	}()
	defer func() {
		cancel()
		<-done
		if errors.Is(hostErr, service.ErrDeviceCleanup) {
			result = hostErr
		}
	}()
	return s.poll(ctx, func(req Request) (Result, error) {
		select {
		case requests <- req:
			return <-results, nil
		case <-ctx.Done():
			return Result{}, ctx.Err()
		case <-done:
			return Result{}, i18n.Problem{Code: "error.stopped"}
		}
	})
}
