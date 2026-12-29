package yamux

import (
	"bytes"
	"context"
	"io"
	"sync"
	"time"
)

type streamState int

const (
	streamOpen streamState = iota
	streamLocalClose
	streamRemoteClose
	streamClosed
	streamReset
)

// Stream represents a logical connection within a session.
type Stream struct {
	id      uint32
	session *Session

	stateLock                   sync.Mutex
	state                       streamState
	closeTimer                  *time.Timer
	recvBuf                     bytes.Buffer
	recvWindow, sendWindow      uint32
	readDeadline, writeDeadline time.Time

	control, data              frameWriter
	recvNotifyCh, sendNotifyCh chan struct{}
}

// An independent control writer lets a reader return receive credit while
// a data write is waiting for its own send window.
type frameWriter struct {
	mu    sync.Mutex
	frame *outboundFrame
}

func (w *frameWriter) send(ctx context.Context, s *Stream, kind uint8, flags uint16, length uint32, body []byte) (bool, error) {
	if w.frame == nil {
		w.frame = &outboundFrame{hdr: make(header, headerSize), done: make(chan error, 1)}
	}
	w.frame.hdr.encode(kind, flags, s.id, length)
	w.frame.body = body
	queued, err := s.session.sendFrame(ctx, w.frame)
	if err != nil {
		// A queued frame may still own both the header and its completion.
		w.frame = nil
	}
	return queued, err
}

func newStream(session *Session, id uint32) *Stream {
	return &Stream{
		id: id, session: session,
		recvWindow: initialStreamWindow, sendWindow: initialStreamWindow,
		recvNotifyCh: make(chan struct{}, 1),
		sendNotifyCh: make(chan struct{}, 1),
	}
}

// Session returns the associated stream session.
func (s *Stream) Session() *Session { return s.session }

// StreamID returns the ID of this stream.
func (s *Stream) StreamID() uint32 { return s.id }

func (s *Stream) wait(notify <-chan struct{}, deadline time.Time) error {
	var timeout <-chan time.Time
	if !deadline.IsZero() {
		timer := time.NewTimer(time.Until(deadline))
		defer timer.Stop()
		timeout = timer.C
	}
	select {
	case <-notify:
	case <-s.session.shutdownCh:
	case <-timeout:
		return ErrTimeout
	}
	return nil
}

// Read drains buffered data before reporting a peer's FIN.
func (s *Stream) Read(b []byte) (int, error) {
	defer asyncNotify(s.recvNotifyCh)
	for {
		s.stateLock.Lock()
		if s.state == streamReset {
			s.stateLock.Unlock()
			return 0, ErrConnectionReset
		}
		if s.recvBuf.Len() != 0 {
			n, _ := s.recvBuf.Read(b)
			s.stateLock.Unlock()
			err := s.sendWindowUpdate(context.Background(), 0)
			if err == ErrSessionShutdown {
				err = nil
			}
			return n, err
		}
		closed := s.state == streamRemoteClose || s.state == streamClosed
		deadline := s.readDeadline
		s.stateLock.Unlock()
		if closed || s.session.IsClosed() {
			return 0, io.EOF
		}
		if len(b) == 0 {
			return 0, nil
		}
		if err := s.wait(s.recvNotifyCh, deadline); err != nil {
			return 0, err
		}
	}
}

// Write sends data in frames bounded by the peer's receive window.
func (s *Stream) Write(b []byte) (int, error) {
	s.data.mu.Lock()
	defer s.data.mu.Unlock()
	total := 0
	for total < len(b) {
		s.stateLock.Lock()
		state, window, deadline := s.state, s.sendWindow, s.writeDeadline
		s.stateLock.Unlock()
		switch state {
		case streamLocalClose, streamClosed:
			return total, ErrStreamClosed
		case streamReset:
			return total, ErrConnectionReset
		}
		if s.session.IsClosed() {
			return total, ErrSessionShutdown
		}
		if window == 0 {
			if err := s.wait(s.sendNotifyCh, deadline); err != nil {
				return total, err
			}
			continue
		}

		n := min(uint64(window), uint64(len(b)-total))
		body := b[total : total+int(n)]
		queued, err := s.data.send(context.Background(), s, typeData, 0, uint32(n), body)
		if queued {
			s.stateLock.Lock()
			s.sendWindow -= uint32(n)
			s.stateLock.Unlock()
		}
		if err != nil {
			return total, err
		}
		total += int(n)
	}
	return total, nil
}

func (s *Stream) sendWindowUpdate(ctx context.Context, flags uint16) error {
	s.control.mu.Lock()
	defer s.control.mu.Unlock()
	maxWindow := s.session.config.MaxStreamWindowSize
	s.stateLock.Lock()
	delta := maxWindow - uint32(s.recvBuf.Len()) - s.recvWindow
	if delta < maxWindow/2 && flags == 0 {
		s.stateLock.Unlock()
		return nil
	}
	s.recvWindow += delta
	s.stateLock.Unlock()
	queued, err := s.control.send(ctx, s, typeWindowUpdate, flags, delta, nil)
	if !queued {
		s.stateLock.Lock()
		s.recvWindow -= delta
		s.stateLock.Unlock()
	}
	return err
}

// Close half-closes the stream. Reads may continue until the peer closes.
func (s *Stream) Close() error {
	s.stateLock.Lock()
	complete := s.state == streamRemoteClose
	switch s.state {
	case streamOpen:
		s.state = streamLocalClose
		if timeout := s.session.config.StreamCloseTimeout; timeout > 0 {
			s.closeTimer = time.AfterFunc(timeout, s.closeTimeout)
		}
	case streamRemoteClose:
		s.state = streamClosed
	default:
		s.stateLock.Unlock()
		return nil
	}
	s.stateLock.Unlock()
	s.notifyWaiting()
	s.control.mu.Lock()
	_, _ = s.control.send(context.Background(), s, typeWindowUpdate, flagFIN, 0, nil)
	s.control.mu.Unlock()
	if complete {
		s.session.closeStream(s.id)
	}
	return nil
}

func (s *Stream) openTimeout() {
	session := s.session
	session.streamLock.Lock()
	_, pending := session.inflight[s.id]
	session.streamLock.Unlock()
	if pending {
		session.logger.Printf("[ERR] yamux: stream %d open timed out (destination=%s)", s.id, session.RemoteAddr())
		session.Close()
	}
}

func (s *Stream) closeTimeout() {
	s.stateLock.Lock()
	if s.state != streamLocalClose {
		s.stateLock.Unlock()
		return
	}
	s.state = streamClosed
	s.closeTimer = nil
	s.stateLock.Unlock()
	s.notifyWaiting()
	s.session.closeStream(s.id)
	hdr := make(header, headerSize)
	hdr.encode(typeWindowUpdate, flagRST, s.id, 0)
	_ = s.session.sendControl(hdr, false)
}

func (s *Stream) forceClose() {
	s.stateLock.Lock()
	if s.closeTimer != nil {
		s.closeTimer.Stop()
		s.closeTimer = nil
	}
	s.state = streamClosed
	s.stateLock.Unlock()
	s.notifyWaiting()
}

// receive publishes the entire payload and its FIN in one state transition.
func (s *Stream) receive(hdr header, data []byte) error {
	flags := hdr.Flags()
	if flags&flagACK != 0 {
		s.session.streamLock.Lock()
		s.session.finishOpenLocked(s.id)
		s.session.streamLock.Unlock()
	}

	s.stateLock.Lock()
	switch {
	case flags&flagRST != 0:
		s.state = streamReset
	case flags&flagFIN != 0:
		switch s.state {
		case streamOpen:
			s.state = streamRemoteClose
		case streamLocalClose:
			s.state = streamClosed
		default:
			s.stateLock.Unlock()
			return ErrUnexpectedFlag
		}
	}
	closed := s.state == streamReset || s.state == streamClosed
	if closed && s.closeTimer != nil {
		s.closeTimer.Stop()
		s.closeTimer = nil
	}
	if hdr.MsgType() == typeWindowUpdate {
		s.sendWindow += hdr.Length()
	} else if s.state != streamReset {
		s.recvWindow -= uint32(len(data))
		s.recvBuf.Write(data)
	}
	s.stateLock.Unlock()

	if closed {
		s.session.closeStream(s.id)
	}
	if flags&(flagFIN|flagRST) != 0 {
		s.notifyWaiting()
	} else if hdr.MsgType() == typeWindowUpdate {
		asyncNotify(s.sendNotifyCh)
	} else {
		asyncNotify(s.recvNotifyCh)
	}
	return nil
}

func (s *Stream) notifyWaiting() {
	asyncNotify(s.recvNotifyCh)
	asyncNotify(s.sendNotifyCh)
}

// SetDeadline sets both I/O deadlines.
func (s *Stream) SetDeadline(t time.Time) error {
	s.stateLock.Lock()
	s.readDeadline, s.writeDeadline = t, t
	s.stateLock.Unlock()
	s.notifyWaiting()
	return nil
}

// SetReadDeadline sets the deadline for blocked and future Read calls.
func (s *Stream) SetReadDeadline(t time.Time) error {
	s.stateLock.Lock()
	s.readDeadline = t
	s.stateLock.Unlock()
	asyncNotify(s.recvNotifyCh)
	return nil
}

// SetWriteDeadline sets the deadline for blocked and future Write calls.
func (s *Stream) SetWriteDeadline(t time.Time) error {
	s.stateLock.Lock()
	s.writeDeadline = t
	s.stateLock.Unlock()
	asyncNotify(s.sendNotifyCh)
	return nil
}

// Shrink releases an idle stream's receive buffer.
func (s *Stream) Shrink() {
	s.stateLock.Lock()
	if s.recvBuf.Len() == 0 {
		s.recvBuf = bytes.Buffer{}
	}
	s.stateLock.Unlock()
}
