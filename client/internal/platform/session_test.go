package platform

import (
	"context"
	"io"
	"testing"
	"testing/synctest"
	"time"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/client/internal/i18n"

	"github.com/stretchr/testify/require"
)

func TestConnectivityRequiresAuthorizedPath(t *testing.T) {
	var update Update
	result := Result{Paths: []waysplice.PathStatus{{Active: true, AuthorizedUntil: time.Now().Add(-time.Minute)}}}
	require.Equal(t, Unauthorized, update.next(result).State)
	result.Snapshot.Node.Ready = true
	require.Equal(t, Waiting, update.next(result).State)
	result.Paths[0].AuthorizedUntil = time.Now().Add(time.Minute)
	update = update.next(result)
	require.Equal(t, Online, update.State)
	result.Paths = nil
	require.Equal(t, Recovering, update.next(result).State)
}

func TestPollPreservesTransportError(t *testing.T) {
	commands := make(chan Command, 2)
	var pendingErr error
	commands <- Command{Request: Request{Topology: QueryTopology}, Reply: func(_ Result, err error) { pendingErr = err }}
	commands <- Command{Request: Request{Node: []byte("replacement")}}
	s := session{commands: commands, publish: func(Update) {}}
	err := s.poll(t.Context(), func(req Request) (Result, error) {
		if req.Node == nil {
			return Result{TopologyPending: req.Topology != ""}, nil
		}
		return Result{Error: &i18n.Problem{Code: "error.reconnect"}}, io.ErrUnexpectedEOF
	})
	require.ErrorIs(t, err, io.ErrUnexpectedEOF)
	require.ErrorIs(t, pendingErr, i18n.Problem{Code: "error.ended"})
}

func TestTopologyPollKeepsSessionResponsive(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		commands := make(chan Command, 3)
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		var replies []string
		commands <- Command{Request: Request{Topology: QueryTopology}, Reply: func(r Result, err error) {
			require.NoError(t, err)
			require.NotNil(t, r.Topology)
			replies = append(replies, "topology")
			close(commands)
		}}
		commands <- Command{Reply: func(_ Result, err error) {
			require.NoError(t, err)
			replies = append(replies, "status")
		}}
		commands <- Command{Request: Request{Topology: QueryTopology}, Reply: func(_ Result, err error) {
			require.ErrorIs(t, err, i18n.Problem{Code: "error.busy"})
			replies = append(replies, "busy")
		}}
		s := session{commands: commands, publish: func(u Update) {
			require.Nil(t, u.Result.Topology)
		}}
		var calls []string
		err := s.poll(ctx, func(req Request) (Result, error) {
			calls = append(calls, req.Topology)
			switch req.Topology {
			case QueryTopology:
				return Result{TopologyPending: true}, nil
			case pollTopology:
				return Result{Topology: &waysplice.TopologySnapshot{}}, nil
			default:
				return Result{}, nil
			}
		})
		require.NoError(t, err)
		require.Equal(t, []string{"status", "busy", "topology"}, replies)
		require.Equal(t, []string{"", QueryTopology, "", pollTopology}, calls)
	})
}
