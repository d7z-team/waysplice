package service

import (
	"context"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
)

type failingDevice struct {
	net.Conn
	calls   atomic.Int32
	failure error
}

func (d *failingDevice) Close() error {
	d.calls.Add(1)
	return errors.Join(d.failure, d.Conn.Close())
}

func TestDeviceCleanup(t *testing.T) {
	p := testProfile(t, "interface: {mode: tun}\ntransport: {listen: {}}")
	for _, tc := range []struct {
		name  string
		cause error
	}{
		{"close", nil},
		{"cancel", context.Canceled},
		{"read failure", io.EOF},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			a, b := net.Pipe()
			defer b.Close()
			d := &failingDevice{Conn: a, failure: errors.New("route removal failed")}
			svc, err := Start(ctx, "", Options{
				Profile:       func() *Profile { return p },
				OpenInterface: func(context.Context, InterfaceConfig) (io.ReadWriteCloser, error) { return d, nil },
			})
			require.NoError(t, err)
			switch tc.cause {
			case context.Canceled:
				cancel()
			case io.EOF:
				require.NoError(t, b.Close())
			}
			if tc.cause != nil {
				<-svc.Done()
				require.EqualValues(t, 1, d.calls.Load())
			}
			results := make(chan error, 4)
			for range cap(results) {
				go func() { results <- svc.Close() }()
			}
			err = svc.Wait()
			require.ErrorIs(t, err, ErrDeviceCleanup)
			require.ErrorIs(t, err, d.failure)
			if tc.cause != nil {
				require.ErrorIs(t, err, tc.cause)
			} else {
				require.NotErrorIs(t, err, errClosed)
			}
			for range cap(results) {
				require.Equal(t, err, <-results)
			}
			require.EqualValues(t, 1, d.calls.Load())
		})
	}
}
