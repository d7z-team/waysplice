package yamux

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"log"
	"math"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Session is used to wrap a reliable ordered connection and to
// multiplex it into multiple streams.
type Session struct {
	remoteGoAway atomic.Bool
	localGoAway  atomic.Bool

	config      *Config
	logger      Logger
	conn        io.ReadWriteCloser
	bufRead     *bufio.Reader
	recvScratch []byte // Owned by the receive loop.
	timers      sync.Pool

	pings    map[uint32]chan struct{}
	pingID   uint32
	pingLock sync.Mutex

	streamLock   sync.Mutex
	nextStreamID uint32
	streams      map[uint32]*Stream
	// A pending open owns one synCh slot, even if its timer is disabled.
	inflight map[uint32]*time.Timer

	synCh    chan struct{}
	acceptCh chan *Stream
	sendCh   chan *outboundFrame

	recvDoneCh chan struct{}
	sendDoneCh chan struct{}

	shutdownOnce sync.Once
	shutdownErr  error
	shutdownCh   chan struct{}
}

type outboundFrame struct {
	hdr  header
	done chan error
	mu   sync.Mutex // Protects buffer ownership and SYN cancellation.
	body []byte

	openDone  <-chan struct{}
	abandoned bool
}

func (f *outboundFrame) openCanceledLocked() bool {
	select {
	case <-f.openDone:
		return true
	default:
		return f.abandoned
	}
}

func newSession(config *Config, conn io.ReadWriteCloser, client bool) (*Session, error) {
	if config == nil {
		config = DefaultConfig()
	}
	if err := VerifyConfig(config); err != nil {
		return nil, err
	}
	logger := config.Logger
	if logger == nil {
		logger = log.New(config.LogOutput, "", log.LstdFlags)
	}

	s := &Session{
		config:     config,
		logger:     logger,
		conn:       conn,
		bufRead:    bufio.NewReader(conn),
		pings:      make(map[uint32]chan struct{}),
		streams:    make(map[uint32]*Stream),
		inflight:   make(map[uint32]*time.Timer),
		synCh:      make(chan struct{}, config.AcceptBacklog),
		acceptCh:   make(chan *Stream, config.AcceptBacklog),
		sendCh:     make(chan *outboundFrame, 64),
		recvDoneCh: make(chan struct{}),
		sendDoneCh: make(chan struct{}),
		shutdownCh: make(chan struct{}),
	}
	if client {
		s.nextStreamID = 1
	} else {
		s.nextStreamID = 2
	}
	// Close each completion channel before shutdown waits for both loops.
	run := func(loop func() error, done chan struct{}) {
		err := loop()
		close(done)
		if err != nil {
			s.shutdown(err)
		}
	}
	go run(s.recvLoop, s.recvDoneCh)
	go run(s.sendLoop, s.sendDoneCh)
	if config.EnableKeepAlive {
		go s.keepalive()
	}
	return s, nil
}

// IsClosed does a safe check to see if we have shutdown
func (s *Session) IsClosed() bool {
	select {
	case <-s.shutdownCh:
		return true
	default:
		return false
	}
}

// CloseChan returns a read-only channel which is closed as
// soon as the session is closed.
func (s *Session) CloseChan() <-chan struct{} {
	return s.shutdownCh
}

// NumStreams returns the number of currently open streams
func (s *Session) NumStreams() int {
	s.streamLock.Lock()
	num := len(s.streams)
	s.streamLock.Unlock()
	return num
}

// Open is used to create a new stream as a net.Conn
func (s *Session) Open() (net.Conn, error) {
	conn, err := s.OpenStream()
	if err != nil {
		return nil, err
	}
	return conn, nil
}

// OpenStream opens a new stream without a caller deadline.
func (s *Session) OpenStream() (*Stream, error) {
	return s.OpenStreamWithContext(context.Background())
}

// OpenStreamWithContext waits for a backlog slot and writes the opening frame.
// Cancellation after a successful return does not affect the stream.
func (s *Session) OpenStreamWithContext(ctx context.Context) (*Stream, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s.IsClosed() {
		return nil, ErrSessionShutdown
	}
	if s.remoteGoAway.Load() {
		return nil, ErrRemoteGoAway
	}
	select {
	case s.synCh <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-s.shutdownCh:
		return nil, ErrSessionShutdown
	}

	s.streamLock.Lock()
	id := s.nextStreamID
	err := ctx.Err()
	switch {
	case s.IsClosed():
		err = ErrSessionShutdown
	case s.remoteGoAway.Load():
		err = ErrRemoteGoAway
	case id >= math.MaxUint32-1:
		err = ErrStreamsExhausted
	}
	if err != nil {
		s.streamLock.Unlock()
		<-s.synCh
		return nil, err
	}
	s.nextStreamID += 2
	stream := newStream(s, id)
	s.streams[id] = stream
	s.inflight[id] = nil
	s.streamLock.Unlock()

	if err := stream.sendWindowUpdate(ctx, flagSYN); err != nil {
		s.closeStream(id)
		stream.forceClose()
		return nil, err
	}
	// Only a sent SYN can time out the session. Its ACK may already be here.
	if timeout := s.config.StreamOpenTimeout; timeout > 0 {
		s.streamLock.Lock()
		if _, pending := s.inflight[id]; pending {
			s.inflight[id] = time.AfterFunc(timeout, stream.openTimeout)
		}
		s.streamLock.Unlock()
	}
	return stream, nil
}

// Accept is used to block until the next available stream
// is ready to be accepted.
func (s *Session) Accept() (net.Conn, error) {
	conn, err := s.AcceptStream()
	if err != nil {
		return nil, err
	}
	return conn, nil
}

// AcceptStream waits for the next stream.
func (s *Session) AcceptStream() (*Stream, error) {
	return s.AcceptStreamWithContext(context.Background())
}

// AcceptStreamWithContext waits for a stream or context cancellation.
func (s *Session) AcceptStreamWithContext(ctx context.Context) (*Stream, error) {
	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case stream := <-s.acceptCh:
			// A canceled SYN can be reset before the application accepts it.
			stream.stateLock.Lock()
			reset := stream.state == streamReset
			stream.stateLock.Unlock()
			if reset {
				continue
			}
			if err := stream.sendWindowUpdate(context.Background(), flagACK); err != nil {
				s.closeStream(stream.id)
				stream.forceClose()
				return nil, err
			}
			return stream, nil
		case <-s.shutdownCh:
			return nil, s.shutdownErr
		}
	}
}

// Close shuts down the connection and all streams.
func (s *Session) Close() error {
	s.shutdown(ErrSessionShutdown)
	return nil
}

func (s *Session) shutdown(err error) {
	s.shutdownOnce.Do(func() {
		s.shutdownErr = err
		close(s.shutdownCh)
		s.conn.Close()
		<-s.recvDoneCh

		s.streamLock.Lock()
		streams := s.streams
		s.streams = nil
		for id := range s.inflight {
			s.finishOpenLocked(id)
		}
		s.streamLock.Unlock()
		for _, stream := range streams {
			stream.forceClose()
		}
		<-s.sendDoneCh
	})
}

// GoAway can be used to prevent accepting further
// connections. It does not close the underlying conn.
func (s *Session) GoAway() error {
	return s.sendControl(s.goAway(goAwayNormal), true)
}

// goAway is used to send a goAway message
func (s *Session) goAway(reason uint32) header {
	s.localGoAway.Store(true)
	hdr := make(header, headerSize)
	hdr.encode(typeGoAway, 0, 0, reason)
	return hdr
}

// Ping measures the round-trip time to the peer.
func (s *Session) Ping() (time.Duration, error) {
	ch := make(chan struct{})
	s.pingLock.Lock()
	id := s.pingID
	s.pingID++
	s.pings[id] = ch
	s.pingLock.Unlock()
	defer func() {
		s.pingLock.Lock()
		delete(s.pings, id)
		s.pingLock.Unlock()
	}()

	hdr := make(header, headerSize)
	hdr.encode(typePing, flagSYN, 0, id)
	if err := s.sendControl(hdr, true); err != nil {
		return 0, err
	}
	start := time.Now()
	select {
	case <-ch:
		return time.Since(start), nil
	case <-time.After(s.config.ConnectionWriteTimeout):
		return 0, ErrTimeout
	case <-s.shutdownCh:
		return 0, ErrSessionShutdown
	}
}

// keepalive is a long running goroutine that periodically does
// a ping to keep the connection alive.
func (s *Session) keepalive() {
	for {
		select {
		case <-time.After(s.config.KeepAliveInterval):
			_, err := s.Ping()
			if err != nil {
				if err != ErrSessionShutdown {
					s.logger.Printf("[ERR] yamux: keepalive failed: %v", err)
					s.shutdown(ErrKeepAliveTimeout)
				}
				return
			}
		case <-s.shutdownCh:
			return
		}
	}
}

func (s *Session) sendControl(hdr header, wait bool) error {
	frame := &outboundFrame{hdr: hdr}
	if wait {
		frame.done = make(chan error, 1)
	}
	_, err := s.sendFrame(context.Background(), frame)
	return err
}

// sendFrame shares one deadline across queueing and writing. A queued frame
// consumes flow-control credit even if its completion arrives after timeout.
func (s *Session) sendFrame(ctx context.Context, frame *outboundFrame) (queued bool, err error) {
	timer, _ := s.timers.Get().(*time.Timer)
	if timer == nil {
		timer = time.NewTimer(s.config.ConnectionWriteTimeout)
	} else {
		timer.Reset(s.config.ConnectionWriteTimeout)
	}
	defer func() {
		timer.Stop()
		s.timers.Put(timer)
	}()

	frame.openDone = ctx.Done()
	select {
	case s.sendCh <- frame:
	case <-frame.openDone:
		return false, ctx.Err()
	case <-s.shutdownCh:
		return false, ErrSessionShutdown
	case <-timer.C:
		return false, ErrConnectionWriteTimeout
	}
	if frame.done == nil {
		return true, nil
	}

	select {
	case err = <-frame.done:
		return true, err
	case <-frame.openDone:
		err = ctx.Err()
	case <-s.shutdownCh:
		err = ErrSessionShutdown
	case <-timer.C:
		err = ErrConnectionWriteTimeout
	}
	frame.mu.Lock()
	if frame.hdr.opensStream() {
		// Commit the open exactly once, even if cancellation races the write.
		select {
		case err = <-frame.done:
		default:
			frame.abandoned = true
		}
	} else {
		frame.body = bytes.Clone(frame.body)
	}
	frame.mu.Unlock()
	return true, err
}

func (s *Session) writeFrame(buf []byte) error {
	n, err := s.conn.Write(buf)
	if err == nil && n != len(buf) {
		return io.ErrShortWrite
	}
	return err
}

func (s *Session) sendLoop() error {
	var buf []byte
	for {
		select {
		case frame := <-s.sendCh:
			opening := frame.hdr.opensStream()
			frame.mu.Lock()
			if opening && frame.openCanceledLocked() {
				frame.mu.Unlock()
				continue
			}
			buf = append(buf[:0], frame.hdr...)
			buf = append(buf, frame.body...)
			frame.body = nil
			frame.mu.Unlock()
			err := s.writeFrame(buf)
			if opening {
				frame.mu.Lock()
				canceled := frame.openCanceledLocked()
				if !canceled {
					frame.done <- err
				}
				frame.mu.Unlock()
				if canceled && err == nil {
					// The peer saw the SYN. Reset it before draining the queue.
					header(buf).encode(typeWindowUpdate, flagRST, frame.hdr.StreamID(), 0)
					err = s.writeFrame(buf)
				}
			} else if frame.done != nil {
				frame.done <- err
			}
			if err != nil {
				s.logger.Printf("[ERR] yamux: failed to write frame: %v", err)
				return err
			}
		case <-s.shutdownCh:
			return nil
		}
	}
}

// recvLoop continues to receive data until a fatal error is encountered
func (s *Session) recvLoop() error {
	hdr := make(header, headerSize)
	for {
		// Read the header
		if _, err := io.ReadFull(s.bufRead, hdr); err != nil {
			if err != io.EOF && !strings.Contains(err.Error(), "closed") && !strings.Contains(err.Error(), "reset by peer") {
				s.logger.Printf("[ERR] yamux: Failed to read header: %v", err)
			}
			return err
		}

		// Verify the version
		if hdr.Version() != protoVersion {
			s.logger.Printf("[ERR] yamux: Invalid protocol version: %d", hdr.Version())
			return ErrInvalidVersion
		}

		var err error
		switch hdr.MsgType() {
		case typeData, typeWindowUpdate:
			err = s.handleStreamMessage(hdr)
		case typePing:
			s.handlePing(hdr)
		case typeGoAway:
			err = s.handleGoAway(hdr)
		default:
			return ErrInvalidMsgType
		}
		if err != nil {
			return err
		}
	}
}

// handleStreamMessage handles either a data or window update frame
func (s *Session) handleStreamMessage(hdr header) error {
	id := hdr.StreamID()
	if hdr.Flags()&flagSYN != 0 {
		if err := s.incomingStream(id); err != nil {
			return err
		}
	}

	s.streamLock.Lock()
	stream := s.streams[id]
	s.streamLock.Unlock()

	// If we do not have a stream, likely we sent a RST
	if stream == nil {
		// Drain any data on the wire
		if hdr.MsgType() == typeData && hdr.Length() > 0 {
			s.logger.Printf("[WARN] yamux: Discarding data for stream: %d", id)
			if _, err := io.CopyN(io.Discard, s.bufRead, int64(hdr.Length())); err != nil {
				return err
			}
		} else {
			s.logger.Printf("[WARN] yamux: frame for missing stream: %v", hdr)
		}
		return nil
	}

	var data []byte
	if length := hdr.Length(); hdr.MsgType() == typeData && length != 0 {
		stream.stateLock.Lock()
		window := stream.recvWindow
		stream.stateLock.Unlock()
		if length > window {
			_ = s.sendControl(s.goAway(goAwayProtoErr), false)
			return ErrRecvWindowExceeded
		}
		// Only the receive loop consumes window credit. Do not block stream
		// reads or deadline changes on the underlying connection.
		if uint64(cap(s.recvScratch)) < uint64(length) {
			s.recvScratch = make([]byte, length)
		}
		data = s.recvScratch[:length]
		if _, err := io.ReadFull(s.bufRead, data); err != nil {
			return err
		}
	}
	err := stream.receive(hdr, data)
	if err != nil {
		if sendErr := s.sendControl(s.goAway(goAwayProtoErr), false); sendErr != nil {
			s.logger.Printf("[WARN] yamux: failed to send go away: %v", sendErr)
		}
	}
	return err
}

func (s *Session) handlePing(hdr header) {
	id := hdr.Length()
	if hdr.Flags()&flagSYN != 0 {
		// A full send queue must not block reading the peer's frames.
		go func() {
			reply := make(header, headerSize)
			reply.encode(typePing, flagACK, 0, id)
			if err := s.sendControl(reply, false); err != nil {
				s.logger.Printf("[WARN] yamux: failed to send ping reply: %v", err)
			}
		}()
		return
	}
	s.pingLock.Lock()
	if ch := s.pings[id]; ch != nil {
		delete(s.pings, id)
		close(ch)
	}
	s.pingLock.Unlock()
}

// handleGoAway is invoked for a typeGoAway frame
func (s *Session) handleGoAway(hdr header) error {
	code := hdr.Length()
	switch code {
	case goAwayNormal:
		s.remoteGoAway.Store(true)
	case goAwayProtoErr:
		s.logger.Printf("[ERR] yamux: received protocol error go away")
		return errors.New("yamux protocol error")
	case goAwayInternalErr:
		s.logger.Printf("[ERR] yamux: received internal error go away")
		return errors.New("remote yamux internal error")
	default:
		s.logger.Printf("[ERR] yamux: received unexpected go away")
		return errors.New("unexpected go away received")
	}
	return nil
}

func (s *Session) incomingStream(id uint32) error {
	if !s.localGoAway.Load() {
		stream := newStream(s, id)
		s.streamLock.Lock()
		if _, ok := s.streams[id]; ok {
			s.streamLock.Unlock()
			_ = s.sendControl(s.goAway(goAwayProtoErr), false)
			return ErrDuplicateStream
		}
		s.streams[id] = stream
		select {
		case s.acceptCh <- stream:
			s.streamLock.Unlock()
			return nil
		default:
			delete(s.streams, id)
			s.streamLock.Unlock()
			s.logger.Printf("[WARN] yamux: backlog exceeded, forcing connection reset")
		}
	}
	hdr := make(header, headerSize)
	hdr.encode(typeWindowUpdate, flagRST, id, 0)
	return s.sendControl(hdr, false)
}

// finishOpenLocked returns the backlog slot exactly once, on ACK or close.
func (s *Session) finishOpenLocked(id uint32) {
	timer, pending := s.inflight[id]
	if !pending {
		return
	}
	if timer != nil {
		timer.Stop()
	}
	delete(s.inflight, id)
	<-s.synCh
}

func (s *Session) closeStream(id uint32) {
	s.streamLock.Lock()
	s.finishOpenLocked(id)
	delete(s.streams, id)
	s.streamLock.Unlock()
}
