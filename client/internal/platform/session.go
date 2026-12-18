// Package platform owns one network session independently of the visible window.
package platform

import (
	"context"
	"errors"
	"time"

	"gopkg.d7z.net/waysplice/client/internal/profile"
	"gopkg.d7z.net/waysplice/service"
)

type State string

const (
	Idle         State = "未连接"
	Permission   State = "等待授权"
	Connecting   State = "正在连接"
	Waiting      State = "等待网络"
	Online       State = "已连接"
	Recovering   State = "正在恢复"
	Unauthorized State = "凭据异常"
	Stopping     State = "正在断开"
	Failed       State = "连接失败"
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

func (u Update) next(r Result) Update {
	switch {
	case r.Recovering:
		u.State = Recovering
	case !r.Snapshot.Node.Ready:
		u.State = Unauthorized
	default:
		u.State = Waiting
		if !u.Started.IsZero() {
			u.State = Recovering
		}
		now := time.Now()
		for _, path := range r.Paths {
			if path.Active && now.Before(path.AuthorizedUntil) {
				if u.Started.IsZero() {
					u.Started = now
				}
				u.State = Online
				break
			}
		}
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
		return errors.New("未知连接模式")
	}
	return s.run(ctx)
}

// poll serializes user actions and status updates. Only transport errors end
// the session immediately; a failed credential replacement keeps the old identity.
func (s session) poll(ctx context.Context, exchange func(Request) (Result, error)) error {
	state := Update{State: Connecting}
	s.publish(state)
	cmd := Command{Request: s.initial}
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	for {
		result, err := exchange(cmd.Request)
		fatal := err != nil
		if result.Error != "" {
			err = errors.New(result.Error)
		}
		if cmd.Reply != nil {
			cmd.Reply(result, err)
		}
		if fatal || err != nil && cmd.Reply == nil {
			return err
		}
		if err == nil {
			state = state.next(result)
			s.publish(state)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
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
func (s session) runLocal(parent context.Context, changes <-chan struct{}) error {
	ctx, cancel := context.WithCancel(parent)
	requests := make(chan Request)
	results := make(chan Result)
	done := make(chan struct{})
	go func() {
		defer close(done)
		h := host{mode: s.initial.Profile.Mode, changes: changes}
		_ = h.serve(ctx, requests, func(r Result) error {
			results <- r
			return nil
		})
	}()
	defer func() {
		cancel()
		<-done
	}()
	return s.poll(ctx, func(req Request) (Result, error) {
		select {
		case requests <- req:
			return <-results, nil
		case <-ctx.Done():
			return Result{}, ctx.Err()
		case <-done:
			return Result{}, errors.New("网络服务已结束")
		}
	})
}
