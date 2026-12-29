package protocol

import (
	"encoding/binary"
	"errors"
	"io"
)

const (
	HeaderSize       = 4
	StripeHeaderSize = 12 // Big-endian run ID (uint64) and packet number (uint32).
	MaxControlFrame  = 64 << 10
)

var ErrFrameTooLarge = errors.New("frame too large")

type Message interface {
	SizeVT() int
	MarshalToSizedBufferVT([]byte) (int, error)
}

// Raw carries opaque data such as ping nonces and signed probe replies.
type Raw []byte

func (b Raw) SizeVT() int                                    { return len(b) }
func (b Raw) MarshalToSizedBufferVT(dst []byte) (int, error) { return copy(dst, b), nil }

// WriteFrame omits the opcode for replies and the handshake.
func WriteFrame(w io.Writer, op Op, m Message) error {
	size := m.SizeVT()
	if size > MaxControlFrame {
		return ErrFrameTooLarge
	}
	header := HeaderSize
	if op != 0 {
		header++
	}
	frame := make([]byte, header+size)
	if op != 0 {
		frame[0] = byte(op)
	}
	binary.BigEndian.PutUint32(frame[header-HeaderSize:], uint32(size))
	if _, err := m.MarshalToSizedBufferVT(frame[header:]); err != nil {
		return err
	}
	return WriteExact(w, frame)
}

func WriteExact(w io.Writer, b []byte) error {
	n, err := w.Write(b)
	if err == nil && n != len(b) {
		return io.ErrShortWrite
	}
	return err
}

func ReadFrame(r io.Reader, limit int) ([]byte, error) {
	return ReadFrameInto(r, limit, make([]byte, HeaderSize))
}

// ReadFrameInto uses the same storage for the length prefix and the payload.
func ReadFrameInto(r io.Reader, limit int, buf []byte) ([]byte, error) {
	header := buf[:HeaderSize]
	if _, err := io.ReadFull(r, header); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(header)
	if limit < 0 || uint64(n) > uint64(limit) {
		return nil, ErrFrameTooLarge
	}
	if cap(buf) < int(n) {
		buf = make([]byte, int(n))
	}
	b := buf[:n]
	_, err := io.ReadFull(r, b)
	return b, err
}
