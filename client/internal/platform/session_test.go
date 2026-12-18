package platform

import (
	"io"
	"testing"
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
	s := session{publish: func(Update) {}}
	err := s.poll(t.Context(), func(Request) (Result, error) {
		return Result{Error: &i18n.Problem{Code: "error.reconnect"}}, io.ErrUnexpectedEOF
	})
	require.ErrorIs(t, err, io.ErrUnexpectedEOF)
}
