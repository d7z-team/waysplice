package yamux

import (
	"bytes"
	"context"
	"io"
	"math"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

func testClient(t testing.TB) (*Session, net.Conn) {
	t.Helper()
	a, b := net.Pipe()
	cfg := DefaultConfig()
	cfg.EnableKeepAlive = false
	cfg.LogOutput = io.Discard
	cfg.AcceptBacklog = 1
	client, err := Client(a, cfg)
	require.NoError(t, err)
	t.Cleanup(func() {
		client.Close()
		b.Close()
	})
	return client, b
}

func TestStreamCloseTimer(t *testing.T) {
	for _, action := range []string{"session shutdown", "peer FIN", "unanswered FIN"} {
		t.Run(action, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				client, remote := testClient(t)
				server, err := Server(remote, client.config)
				require.NoError(t, err)
				defer server.Close()
				outgoing, err := client.OpenStream()
				require.NoError(t, err)
				incoming, err := server.AcceptStream()
				require.NoError(t, err)
				require.NoError(t, outgoing.Close())
				synctest.Wait()
				require.Equal(t, 1, client.NumStreams())
				switch action {
				case "session shutdown":
					require.NoError(t, client.Close())
					require.Zero(t, client.NumStreams())
				case "peer FIN":
					_, err = incoming.Write([]byte("reply"))
					require.NoError(t, err)
					require.NoError(t, incoming.Close())
					data, err := io.ReadAll(outgoing)
					require.NoError(t, err)
					require.Equal(t, "reply", string(data))
				case "unanswered FIN":
					time.Sleep(client.config.StreamCloseTimeout)
					synctest.Wait()
					require.Zero(t, client.NumStreams())
					require.Zero(t, server.NumStreams())
				}
			})
		})
	}
}

func TestOpenBacklog(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, remote := testClient(t)
		go func() { _, _ = io.Copy(io.Discard, remote) }()
		ctx, cancel := context.WithCancel(t.Context())
		first, err := client.OpenStreamWithContext(ctx)
		cancel()
		require.NoError(t, err)
		ctx, cancel = context.WithTimeout(t.Context(), time.Second)
		start := time.Now()
		_, err = client.OpenStreamWithContext(ctx)
		cancel()
		require.ErrorIs(t, err, context.DeadlineExceeded)
		require.Equal(t, time.Second, time.Since(start))

		hdr := make(header, headerSize)
		hdr.encode(typeWindowUpdate, flagACK, first.StreamID(), 0)
		_, err = remote.Write(hdr)
		require.NoError(t, err)
		second, err := client.OpenStream()
		require.NoError(t, err)
		require.Equal(t, first.StreamID()+2, second.StreamID())

		// A repeated ACK for the first stream cannot release the second slot.
		_, err = remote.Write(hdr)
		require.NoError(t, err)
		opened := make(chan error, 1)
		go func() {
			_, err := client.OpenStream()
			opened <- err
		}()
		synctest.Wait()
		require.Equal(t, 2, client.NumStreams())
		hdr.encode(typeWindowUpdate, flagRST, second.StreamID(), 0)
		_, err = remote.Write(hdr)
		require.NoError(t, err)
		require.NoError(t, <-opened)
		require.Equal(t, 2, client.NumStreams())
		time.Sleep(client.config.StreamOpenTimeout)
		synctest.Wait()
		require.True(t, client.IsClosed())
	})
}

func TestStreamIDExhaustion(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, remote := testClient(t)
		server, err := Server(remote, client.config)
		require.NoError(t, err)
		defer server.Close()
		for _, pair := range []struct {
			local, peer *Session
			last        uint32
		}{
			{client, server, math.MaxUint32 - 2},
			{server, client, math.MaxUint32 - 3},
		} {
			pair.local.nextStreamID = pair.last
			out, err := pair.local.OpenStream()
			require.NoError(t, err)
			require.Equal(t, pair.last, out.StreamID())
			in, err := pair.peer.AcceptStream()
			require.NoError(t, err)
			for range 2 {
				_, err = pair.local.OpenStream()
				require.ErrorIs(t, err, ErrStreamsExhausted)
			}
			_, err = out.Write([]byte("live"))
			require.NoError(t, err)
			require.NoError(t, out.Close())
			b, err := io.ReadAll(in)
			require.NoError(t, err)
			require.Equal(t, "live", string(b))
			require.NoError(t, in.Close())
			_, err = pair.local.OpenStream()
			require.ErrorIs(t, err, ErrStreamsExhausted)
		}
	})
}

func TestChaosCanceledOpens(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, remote := testClient(t)
		// Stall one write, fill the queue behind it, then block admission.
		for range cap(client.sendCh) + 2 {
			ctx, cancel := context.WithTimeout(t.Context(), time.Millisecond)
			_, err := client.OpenStreamWithContext(ctx)
			cancel()
			require.ErrorIs(t, err, context.DeadlineExceeded)
		}
		require.Zero(t, client.NumStreams())
		require.Empty(t, client.synCh)
		require.Empty(t, client.inflight)
		hdr := make(header, headerSize)
		_, err := io.ReadFull(remote, hdr)
		require.NoError(t, err)
		require.Equal(t, flagSYN, hdr.Flags())
		id := hdr.StreamID()
		hdr.encode(typeWindowUpdate, flagACK, id, 0)
		_, err = remote.Write(hdr)
		require.NoError(t, err)
		_, err = io.ReadFull(remote, hdr)
		require.NoError(t, err)
		require.Equal(t, flagRST, hdr.Flags())
		require.Equal(t, id, hdr.StreamID())
		synctest.Wait()
		require.Empty(t, client.sendCh)

		// Resume the transport immediately after canceling, before the
		// opening goroutine necessarily observes the cancellation.
		for range 8 {
			ctx, cancel := context.WithCancel(t.Context())
			result := make(chan error, 1)
			go func() {
				_, err := client.OpenStreamWithContext(ctx)
				result <- err
			}()
			synctest.Wait()
			cancel()
			_, err = io.ReadFull(remote, hdr)
			require.NoError(t, err)
			require.Equal(t, flagSYN, hdr.Flags())
			require.ErrorIs(t, <-result, context.Canceled)
			_, err = io.ReadFull(remote, hdr)
			require.NoError(t, err)
			require.Equal(t, flagRST, hdr.Flags())
		}

		require.Zero(t, client.NumStreams())
	})
}

func TestAcceptAfterCanceledOpen(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, remote := testClient(t)
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		_, err := client.OpenStreamWithContext(ctx)
		cancel()
		require.ErrorIs(t, err, context.DeadlineExceeded)
		server, err := Server(remote, client.config)
		require.NoError(t, err)
		defer server.Close()
		synctest.Wait()
		require.Zero(t, server.NumStreams())
		ctx, cancel = context.WithTimeout(t.Context(), time.Second)
		_, err = server.AcceptStreamWithContext(ctx)
		cancel()
		require.ErrorIs(t, err, context.DeadlineExceeded)

		out, err := client.OpenStream()
		require.NoError(t, err)
		in, err := server.AcceptStream()
		require.NoError(t, err)
		require.Equal(t, out.StreamID(), in.StreamID())
		time.Sleep(2 * client.config.StreamOpenTimeout)
		require.False(t, client.IsClosed())
	})
}

func TestPendingRequestsOnWriteTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, remote := testClient(t)
		_, err := client.OpenStream()
		require.ErrorIs(t, err, ErrConnectionWriteTimeout)
		require.Zero(t, client.NumStreams())

		_, err = client.Ping()
		require.ErrorIs(t, err, ErrConnectionWriteTimeout)
		synctest.Wait()
		require.Empty(t, client.pings)

		// Once the peer resumes, neither abandoned request should close the session.
		_, err = io.CopyN(io.Discard, remote, 3*headerSize)
		require.NoError(t, err)
		time.Sleep(2 * client.config.StreamOpenTimeout)
		require.False(t, client.IsClosed())
	})
}

func TestStreamWriteCompletion(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, remote := testClient(t)
		go func() { _, _ = io.CopyN(io.Discard, remote, headerSize) }()
		stream, err := client.OpenStream()
		require.NoError(t, err)
		payload := []byte("first")
		_, err = stream.Write(payload)
		require.ErrorIs(t, err, ErrConnectionWriteTimeout)
		clear(payload)

		frame := make([]byte, headerSize+len(payload))
		_, err = io.ReadFull(remote, frame)
		require.NoError(t, err)
		require.Equal(t, "first", string(frame[headerSize:]))
		synctest.Wait()

		done := make(chan error, 1)
		go func() {
			_, err := stream.Write([]byte("next"))
			done <- err
		}()
		synctest.Wait()
		select {
		case err := <-done:
			t.Fatalf("write completed before its frame was read: %v", err)
		default:
		}
		// net.Pipe returns at most one Write per Read.
		n, err := remote.Read(frame)
		require.NoError(t, err)
		require.Equal(t, headerSize+4, n)
		require.EqualValues(t, 4, header(frame).Length())
		require.Equal(t, "next", string(frame[headerSize:n]))
		require.NoError(t, <-done)
		synctest.Wait()
		require.Equal(t, initialStreamWindow-9, stream.sendWindow)
	})
}

type shortWriteConn struct{ net.Conn }

func (c shortWriteConn) Write(b []byte) (int, error) {
	return len(b) - 1, nil
}

func TestShortFrameWrite(t *testing.T) {
	local, remote := net.Pipe()
	defer remote.Close()
	config := DefaultConfig()
	config.LogOutput = io.Discard
	client, err := Client(shortWriteConn{local}, config)
	require.NoError(t, err)
	defer client.Close()
	_, err = client.OpenStream()
	require.Error(t, err)
	<-client.CloseChan()
	require.ErrorIs(t, client.shutdownErr, io.ErrShortWrite)
}

func TestFinalDataFrame(t *testing.T) {
	for _, payload := range []string{"last", "la"} {
		t.Run(payload, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				client, remote := testClient(t)
				go func() { _, _ = io.CopyN(io.Discard, remote, headerSize) }()
				stream, err := client.OpenStream()
				require.NoError(t, err)
				go func() {
					hdr := make(header, headerSize)
					hdr.encode(typeData, flagACK|flagFIN, stream.StreamID(), 4)
					_, _ = remote.Write(hdr)
					time.Sleep(time.Second)
					_, _ = remote.Write([]byte(payload))
					if len(payload) < 4 {
						remote.Close()
					}
				}()
				data, err := io.ReadAll(stream)
				require.NoError(t, err)
				if len(payload) == 4 {
					require.Equal(t, "last", string(data))
				} else {
					require.Empty(t, data)
					<-client.CloseChan()
				}
			})
		})
	}
}

func TestStreamWindowAndDeadlines(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, remote := testClient(t)
		server, err := Server(remote, client.config)
		require.NoError(t, err)
		defer server.Close()
		out, err := client.OpenStream()
		require.NoError(t, err)
		in, err := server.AcceptStream()
		require.NoError(t, err)
		require.NoError(t, in.SetReadDeadline(time.Now().Add(time.Second)))
		_, err = in.Read(make([]byte, 1))
		require.ErrorIs(t, err, ErrTimeout)
		require.NoError(t, in.SetReadDeadline(time.Time{}))
		require.NoError(t, out.SetWriteDeadline(time.Now().Add(time.Second)))
		payload := bytes.Repeat([]byte{7}, int(initialStreamWindow)+1)
		n, err := out.Write(payload)
		require.ErrorIs(t, err, ErrTimeout)
		require.Equal(t, int(initialStreamWindow), n)
		require.NoError(t, out.SetWriteDeadline(time.Time{}))
		go func() {
			_, _ = out.Write(payload[n:])
			out.Close()
		}()
		data, err := io.ReadAll(in)
		require.NoError(t, err)
		require.Equal(t, payload, data)
	})
}

func BenchmarkStreamTransfer(b *testing.B) {
	client, remote := testClient(b)
	server, err := Server(remote, client.config)
	require.NoError(b, err)
	defer server.Close()
	out, err := client.OpenStream()
	require.NoError(b, err)
	in, err := server.AcceptStream()
	require.NoError(b, err)
	data := make([]byte, 1024)
	buf := make([]byte, len(data))
	b.SetBytes(int64(len(data)))
	for b.Loop() {
		if _, err := out.Write(data); err != nil {
			b.Fatal(err)
		}
		if _, err := io.ReadFull(in, buf); err != nil {
			b.Fatal(err)
		}
	}
}
