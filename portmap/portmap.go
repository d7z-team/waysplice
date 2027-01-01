// Package portmap forwards host or user-space sockets to fixed TCP and UDP targets.
package portmap

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"gopkg.d7z.net/waysplice/internal/netlisten"
)

// Idle timeouts apply to both directions of a mapping.
const (
	DefaultTCPIdleTimeout = 5 * time.Minute
	DefaultUDPIdleTimeout = 2 * time.Minute
)

// Dial opens a new connection to a fixed target. It must honor ctx while dialing.
// ServeTCP and ServeUDP allow up to 15 seconds per attempt.
type Dial func(ctx context.Context) (net.Conn, error)

func (dial Dial) connect(ctx context.Context) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	return dial(ctx)
}

// TCPOptions configures a TCP listener.
type TCPOptions struct {
	// MaxConnections includes pending target dials. Zero selects 128.
	MaxConnections int
	// IdleTimeout is refreshed by forwarded bytes in either direction. Zero uses DefaultTCPIdleTimeout.
	IdleTimeout time.Duration
	// ProxyProtocol sends a single header before payload. The accepted
	// connection must expose both endpoints as *net.TCPAddr.
	ProxyProtocol ProxyProtocol
}

// ServeTCP owns listener, rejects excess connections and waits for admitted
// connections on shutdown.
func ServeTCP(ctx context.Context, listener net.Listener, dial Dial, opts TCPOptions) error {
	if err := opts.ProxyProtocol.Validate("tcp"); err != nil {
		listener.Close()
		return err
	}
	if opts.MaxConnections < 0 || opts.IdleTimeout < 0 {
		listener.Close()
		return errors.New("negative TCP connection limit or timeout")
	}
	if opts.MaxConnections == 0 {
		opts.MaxConnections = 128
	}
	if opts.IdleTimeout == 0 {
		opts.IdleTimeout = DefaultTCPIdleTimeout
	}
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(ctx, func() { listener.Close() })
	slots := make(chan struct{}, opts.MaxConnections)
	var wg sync.WaitGroup
	defer func() {
		stop()
		cancel()
		listener.Close()
		wg.Wait()
	}()
	for {
		client, err := netlisten.AcceptTCP(listener, ctx.Done())
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
		select {
		case slots <- struct{}{}:
			wg.Go(func() {
				defer func() { <-slots }()
				target, err := dial.connect(ctx)
				if err != nil {
					client.Close()
					return
				}
				forwardTCP(ctx, client, target, opts)
			})
		default:
			client.Close()
		}
	}
}

type idleTimeoutWriter struct {
	dst   io.Writer
	timer *time.Timer
	idle  time.Duration
}

func (w idleTimeoutWriter) Write(p []byte) (int, error) {
	n, err := w.dst.Write(p)
	if n > 0 {
		w.timer.Reset(w.idle)
	}
	return n, err
}

func forwardTCP(ctx context.Context, client, target net.Conn, opts TCPOptions) {
	closeBoth := sync.OnceFunc(func() {
		client.Close()
		target.Close()
	})
	defer closeBoth()
	stop := context.AfterFunc(ctx, closeBoth)
	defer stop()
	timer := time.AfterFunc(opts.IdleTimeout, closeBoth)
	defer timer.Stop()
	if opts.ProxyProtocol != "" {
		src, _ := client.RemoteAddr().(*net.TCPAddr)
		dst, _ := client.LocalAddr().(*net.TCPAddr)
		header := opts.ProxyProtocol.appendHeader(make([]byte, 0, proxyV1MaxHeader), proxyStream, src.AddrPort(), dst.AddrPort())
		if header == nil {
			return
		}
		if n, err := target.Write(header); err != nil || n != len(header) {
			return
		}
	}
	copyTo := func(dst, src net.Conn) {
		if _, err := io.Copy(idleTimeoutWriter{dst, timer, opts.IdleTimeout}, src); err == nil {
			if half, ok := dst.(interface{ CloseWrite() error }); ok && half.CloseWrite() == nil {
				return
			}
		}
		closeBoth()
	}
	repliesDone := make(chan struct{})
	go func() {
		defer close(repliesDone)
		copyTo(client, target)
	}()
	copyTo(target, client)
	<-repliesDone
}

// UDPOptions configures a UDP listener.
type UDPOptions struct {
	// MaxSessions defaults to 1024.
	MaxSessions int
	// IdleTimeout is refreshed by traffic in either direction. Zero uses DefaultUDPIdleTimeout.
	IdleTimeout time.Duration
	// ProxyProtocol sends a v2 header in each datagram. It requires a specific local IP.
	ProxyProtocol ProxyProtocol
}

const (
	udpBufferSize    = 65535
	udp4PayloadLimit = 65535 - 20 - 8
	udp6PayloadLimit = 65535 - 8
)

// ServeUDP owns a UDP listener and preserves datagram boundaries and reply addresses.
// Each client gets one connected target socket. Cancellation releases all associations.
func ServeUDP(ctx context.Context, listener net.PacketConn, dial Dial, opts UDPOptions) error {
	if err := opts.ProxyProtocol.Validate("udp"); err != nil {
		listener.Close()
		return err
	}
	var listenAddr netip.AddrPort
	var headerLen int
	if opts.ProxyProtocol != "" {
		local, _ := listener.LocalAddr().(*net.UDPAddr)
		listenAddr = local.AddrPort()
		if !listenAddr.IsValid() || listenAddr.Addr().Unmap().IsUnspecified() {
			listener.Close()
			return errors.New("UDP PROXY protocol requires a specific listener IP")
		}
		_, size := proxyV2AddressBlock(listenAddr.Addr())
		headerLen = proxyV2FixedLen + size
	}
	if opts.MaxSessions < 0 || opts.IdleTimeout < 0 {
		listener.Close()
		return errors.New("negative UDP association limit or timeout")
	}
	if opts.MaxSessions == 0 {
		opts.MaxSessions = 1024
	}
	if opts.IdleTimeout == 0 {
		opts.IdleTimeout = DefaultUDPIdleTimeout
	}
	var mu sync.Mutex
	targets := make(map[netip.AddrPort]net.Conn)
	closeSockets := sync.OnceFunc(func() {
		listener.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range targets {
			c.Close()
		}
	})
	stop := context.AfterFunc(ctx, closeSockets)
	var wg sync.WaitGroup
	defer func() {
		stop()
		closeSockets()
		wg.Wait()
	}()

	startSession := func(client *net.UDPAddr, target net.Conn) error {
		netlisten.GrowUDPWriteBuffer(target)
		key := client.AddrPort()
		mu.Lock()
		if err := ctx.Err(); err != nil {
			mu.Unlock()
			target.Close()
			return err
		}
		targets[key] = target
		mu.Unlock()
		wg.Go(func() {
			defer func() {
				mu.Lock()
				delete(targets, key)
				mu.Unlock()
				target.Close()
			}()
			forwardReplies(target, func(reply []byte) error {
				if err := target.SetDeadline(time.Now().Add(opts.IdleTimeout)); err != nil {
					return err
				}
				_, err := listener.WriteTo(reply, client)
				return err
			})
		})
		return nil
	}

	netlisten.GrowUDPWriteBuffer(listener)
	buf := make([]byte, headerLen+udpBufferSize)
	prefix, payload := buf[:0:headerLen], buf[headerLen:]
	for {
		n, from, err := listener.ReadFrom(payload)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
		client, ok := from.(*net.UDPAddr)
		if !ok {
			return errors.New("listener must supply UDP addresses")
		}
		clientAddr := client.AddrPort()
		packet := buf[:headerLen+n]
		if headerLen != 0 {
			header := opts.ProxyProtocol.appendHeader(prefix, proxyDatagram, clientAddr, listenAddr)
			if len(header) != headerLen || len(packet) > udp6PayloadLimit {
				continue
			}
		}
		mu.Lock()
		target := targets[clientAddr]
		full := len(targets) >= opts.MaxSessions
		mu.Unlock()
		opening := target == nil
		if opening {
			if full {
				continue
			}
			target, err = dial.connect(ctx)
			if err != nil {
				continue
			}
		}
		// Oversized datagrams must not claim or refresh a session.
		if headerLen != 0 && len(packet) > udp4PayloadLimit {
			remote, _ := target.RemoteAddr().(*net.UDPAddr)
			if !remote.AddrPort().Addr().Unmap().Is6() {
				if opening {
					target.Close()
				}
				continue
			}
		}
		if err := target.SetDeadline(time.Now().Add(opts.IdleTimeout)); err != nil {
			target.Close()
			continue
		}
		if opening {
			if err := startSession(client, target); err != nil {
				return err
			}
		}
		if written, err := target.Write(packet); err != nil || written != len(packet) {
			target.Close()
		}
	}
}

func copyReplies(c net.Conn, send func([]byte) error) {
	var reply [udpBufferSize]byte
	for {
		n, err := c.Read(reply[:])
		if err != nil || send(reply[:n]) != nil {
			return
		}
	}
}
