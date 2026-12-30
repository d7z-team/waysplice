//go:build (linux && !android) || windows || (darwin && !ios)

package platform

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"time"

	"gopkg.d7z.net/waysplice/client/internal/i18n"
	"gopkg.d7z.net/waysplice/client/internal/profile"
	"gopkg.d7z.net/waysplice/internal/limits"
	"gopkg.d7z.net/waysplice/service"
)

func Storage(dir string) (profile.Store, error) {
	if dir == "" {
		base, err := os.UserConfigDir()
		if err != nil {
			return profile.Store{}, err
		}
		dir = filepath.Join(base, "waysplice")
	}
	path, err := filepath.Abs(dir)
	return profile.Store{Dir: path}, err
}

func (s session) run(ctx context.Context) error {
	if s.initial.Profile.Mode == service.ModeForward {
		return s.runLocal(ctx, service.Options{}, nil)
	}
	conn, done, err := connectHelper(ctx)
	if err != nil {
		return err
	}
	stopIO := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer func() {
		if stopIO() {
			_ = conn.Close()
		}
		select {
		case <-done:
		case <-time.After(10 * time.Second):
		}
	}()
	return s.poll(ctx, func(req Request) (Result, error) {
		var result Result
		err := conn.SetDeadline(time.Now().Add(time.Minute))
		if err == nil {
			err = send(conn, req)
			if _, oversized := errors.AsType[*limits.Error](err); oversized {
				problem := i18n.Describe(err)
				return Result{Error: &problem}, nil
			}
		}
		if err == nil {
			err = receive(conn, &result)
		}
		if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
			err = i18n.Problem{Code: "error.vpnClosed"}
		}
		return result, err
	})
}

// The private listener exists only during authorization. Verify the elevated
// process before passing any deployment data to it.
func connectHelper(ctx context.Context) (net.Conn, <-chan struct{}, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, nil, err
	}
	listener, cleanup, err := listen()
	if err != nil {
		return nil, nil, err
	}
	defer cleanup()
	defer listener.Close()
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	verify, wait, err := elevate(exe, listener.Addr().String())
	if err != nil {
		return nil, nil, err
	}
	done := make(chan struct{})
	go func() {
		wait()
		close(done)
		_ = listener.Close()
	}()
	timeout, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	stop := context.AfterFunc(timeout, func() { _ = listener.Close() })
	defer stop()
	conn, err := listener.Accept()
	if err != nil {
		return nil, nil, i18n.Problem{Code: "error.vpnStart"}
	}
	if !verify(conn) {
		_ = conn.Close()
		return nil, nil, i18n.Problem{Code: "error.vpnIdentity"}
	}
	return conn, done, nil
}

// ServeVPN runs the privileged VPN host for a single desktop client.
func ServeVPN(ctx context.Context, conn net.Conn) error {
	return serveControl(ctx, conn, service.Options{}, nil)
}

// Keep reading while the service starts so UI exit cancels a pending operation.
func serveControl(parent context.Context, conn net.Conn, opts service.Options, changes <-chan struct{}) error {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	defer conn.Close()
	closeOnCancel := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer closeOnCancel()
	requests := make(chan Request)
	go func() {
		defer cancel()
		for {
			var q Request
			if receive(conn, &q) != nil {
				return
			}
			select {
			case requests <- q:
			case <-ctx.Done():
				return
			}
		}
	}()
	h := host{mode: service.ModeVPN, options: opts, changes: changes}
	return h.serve(ctx, requests, func(r Result) error {
		err := send(conn, r)
		if _, oversized := errors.AsType[*limits.Error](err); oversized {
			problem := i18n.Describe(err)
			return send(conn, Result{Error: &problem})
		}
		return err
	})
}

const maxMessage = 8 << 20

func send(w io.Writer, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	defer clear(data)
	if len(data) > maxMessage {
		return &limits.Error{Object: "VPN message", Actual: len(data), Limit: maxMessage}
	}
	if err = binary.Write(w, binary.BigEndian, uint32(len(data))); err != nil {
		return err
	}
	n, err := w.Write(data)
	if n != len(data) && err == nil {
		return io.ErrShortWrite
	}
	return err
}

func receive(r io.Reader, v any) error {
	var size uint32
	if err := binary.Read(r, binary.BigEndian, &size); err != nil {
		return err
	}
	if size > maxMessage {
		return &limits.Error{Object: "VPN message", Actual: int(size), Limit: maxMessage}
	}
	if size == 0 {
		return errors.New("invalid control message length")
	}
	data := make([]byte, size)
	defer clear(data)
	if _, err := io.ReadFull(r, data); err != nil {
		return err
	}
	return json.Unmarshal(data, v)
}

func SetLanguage(i18n.Language) error { return nil }

func OnWindowChange(func(bool)) {}

func SystemBackgroundSettings() *BackgroundSettings { return nil }

func ReadDisplay() (DisplaySettings, error) { return DisplaySettings{}, nil }

func MatchFont(i18n.Language, rune, int) (string, int) { return "", 0 }

func UpdateNotificationLanguage(i18n.Language) {}
