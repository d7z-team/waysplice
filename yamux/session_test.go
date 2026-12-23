package yamux

import (
	"bytes"
	"io"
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
		first, err := client.OpenStream()
		require.NoError(t, err)
		hdr := make(header, headerSize)
		hdr.encode(typeWindowUpdate, flagACK, first.StreamID(), 0)
		_, err = remote.Write(hdr)
		require.NoError(t, err)
		second, err := client.OpenStream()
		require.NoError(t, err)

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
		_, err = io.CopyN(io.Discard, remote, 2*headerSize)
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
