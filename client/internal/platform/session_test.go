package platform

import (
	"testing"
	"time"

	"gopkg.d7z.net/waysplice"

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
