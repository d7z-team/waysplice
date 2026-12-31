package waysplice

import (
	"context"
	"iter"
	"sync"
	"time"

	"gopkg.d7z.net/waysplice/internal/protocol"
)

const (
	queryIDSize      = 16
	queryLifetime    = 30 * time.Second
	queryRetention   = 2 * queryLifetime
	maxRecentQueries = 1024
)

type queryKey struct {
	origin PeerID
	id     [queryIDSize]byte
}

// Collect replies serially while bounding the number of open neighbor streams.
func branchReplies[T any](ctx context.Context, neighbors []*session, query func(context.Context, *session, chan<- T)) <-chan T {
	jobs := make(chan *session, len(neighbors))
	for _, s := range neighbors {
		jobs <- s
	}
	close(jobs)
	results := make(chan T)
	var workers sync.WaitGroup
	for range min(4, len(neighbors)) {
		workers.Go(func() {
			for s := range jobs {
				if ctx.Err() != nil {
					return
				}
				query(ctx, s, results)
			}
		})
	}
	go func() {
		workers.Wait()
		close(results)
	}()
	return results
}

// Lookup accepts a stream close after the last reply. Topology requires an
// explicit empty frame to distinguish a complete branch from an interrupted one.
func (s *session) queryFrames(ctx context.Context, op protocol.Op, body protocol.Message) iter.Seq2[[]byte, error] {
	return func(yield func([]byte, error) bool) {
		c, err := s.openRequest(ctx, op, body)
		if err != nil {
			yield(nil, err)
			return
		}
		defer c.Close()
		stop := context.AfterFunc(ctx, func() { _ = c.SetReadDeadline(time.Now()) })
		defer stop()
		for {
			data, err := protocol.ReadFrame(c, protocol.MaxControlFrame)
			if err != nil {
				yield(nil, err)
				return
			}
			if len(data) == 0 || !yield(data, nil) {
				return
			}
		}
	}
}
