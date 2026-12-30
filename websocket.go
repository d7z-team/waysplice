package waysplice

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"time"

	"gopkg.d7z.net/waysplice/internal/netlisten"
	"gopkg.d7z.net/waysplice/pki"

	"github.com/coder/websocket"
)

func (n *Node) prepareWebSockets(cluster pki.Cluster) error {
	if len(n.o.Auth.TrustedWebSockets) == 0 {
		return nil
	}
	n.webSockets = make(map[string]*netlisten.WebSocket, len(n.o.Auth.TrustedWebSockets))
	for _, raw := range n.o.Auth.TrustedWebSockets {
		u, err := netlisten.ParseWebSocket(raw, false)
		if err != nil {
			return err
		}
		if u.IP.IsValid() && cluster.Contains(u.IP.WithZone("")) {
			return errors.New("WebSocket entrypoint is inside the mesh")
		}
		n.webSockets[raw] = u
	}
	return nil
}

// The HTTP transport hides the TCP addresses after an outbound Upgrade.
// Retain them for path selection and diagnostics.
type webSocketConn struct {
	net.Conn
	socket        *websocket.Conn
	local, remote net.Addr
	contact       *netlisten.WebSocket
}

func (n *Node) webSocketStream(ws *websocket.Conn, tcp net.Conn, contact *netlisten.WebSocket) *webSocketConn {
	stream := websocket.NetConn(n.ctx, ws, websocket.MessageBinary)
	if tcp == nil {
		tcp = stream
	}
	return &webSocketConn{Conn: stream, socket: ws, local: tcp.LocalAddr(), remote: tcp.RemoteAddr(), contact: contact}
}

func (c *webSocketConn) LocalAddr() net.Addr  { return c.local }
func (c *webSocketConn) RemoteAddr() net.Addr { return c.remote }
func (c *webSocketConn) Close() error {
	err := c.socket.CloseNow()
	_ = c.Conn.Close()
	return err
}

// ServeWebSocket upgrades a request routed to a mesh WebSocket endpoint.
// Host HTTP servers should mount it only at their intended path. The inner
// TLS handshake uses the same admission policy as an inbound TCP connection.
func (n *Node) ServeWebSocket(w http.ResponseWriter, r *http.Request) {
	remote, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil || !n.endpointAllowed("tcp", remote, true) || r.ProtoMajor != 1 || r.ProtoMinor != 1 {
		http.NotFound(w, r)
		return
	}
	ws, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	c := n.webSocketStream(ws, nil, nil)
	if !n.tryInboundHandshake(func() { _, _ = n.attachTLS(n.ctx, c, n.o.UpstreamPeer, nil, false, nil, netip.AddrPort{}) }) {
		_ = c.Close()
	}
}

// ConnectWebSocket connects to an exact URL in Auth.TrustedWebSockets.
// Concurrent callers share the same bounded connection attempt.
func (n *Node) ConnectWebSocket(ctx context.Context, raw string) (PeerID, error) {
	contact := n.webSockets[raw]
	if contact == nil {
		return PeerID{}, ErrPathPolicy
	}
	s, err := n.dialContact(ctx, endpointDialKey{webSocket: contact}, true)
	if err != nil {
		return PeerID{}, err
	}
	return s.peer, nil
}

func (n *Node) dialWebSocket(ctx context.Context, peer PeerID, contact *netlisten.WebSocket) (*session, error) {
	ctx, cancel := context.WithTimeout(ctx, n.o.DialTimeout)
	defer cancel()
	ips := []netip.Addr{contact.IP}
	if !contact.IP.IsValid() {
		var err error
		ips, err = n.o.Transport.LookupIP(ctx, "ip", contact.Hostname())
		if err != nil {
			return nil, err
		}
	}
	var candidates []Endpoint
	for _, ip := range ips {
		ep := Endpoint{"tcp", netip.AddrPortFrom(ip.Unmap(), contact.PortNumber)}
		if n.policy.Load().physicalEndpoint(ep) && n.allowOutbound(ep) && n.endpointAllowed("ws", ep.Address, false) {
			candidates = append(candidates, ep)
		}
	}
	if len(candidates) == 0 {
		return nil, errOutboundEndpointDenied
	}
	prioritizeDialCandidates(candidates)
	deadline, _ := ctx.Deadline()
	var last error
	for i, ep := range candidates {
		if ctx.Err() != nil {
			break
		}
		// A gateway may complete Upgrade even when its mesh backend is down.
		// Budget the entire handshake, including mesh TLS, per DNS result.
		attempt, stop := context.WithTimeout(ctx, time.Until(deadline)/time.Duration(len(candidates)-i))
		until, _ := attempt.Deadline()
		conn, err := n.upgradeWebSocket(attempt, contact, ep.Address)
		if err != nil {
			stop()
			last = err
			continue
		}
		s, err := n.attachTLS(attempt, conn, peer, nil, true, nil, netip.AddrPort{})
		stop()
		// NetConn may cancel an active read before the context timer fires.
		if err == nil || time.Now().Before(until) || errors.Is(err, ErrPathPolicy) {
			return s, err
		}
		last = context.DeadlineExceeded
	}
	return nil, errors.Join(ctx.Err(), last)
}

// Preserve the configured Host and TLS name while dialing the checked IP.
func (n *Node) upgradeWebSocket(ctx context.Context, contact *netlisten.WebSocket, address netip.AddrPort) (net.Conn, error) {
	tcp, err := n.dialTCP(ctx, address)
	if err != nil {
		return nil, err
	}
	tr := &http.Transport{
		DialContext:            func(context.Context, string, string) (net.Conn, error) { return tcp, nil },
		Protocols:              new(http.Protocols),
		MaxResponseHeaderBytes: 32 << 10,
	}
	tr.Protocols.SetHTTP1(true)
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	ws, _, err := websocket.Dial(ctx, contact.String(), &websocket.DialOptions{HTTPClient: client}) //nolint:bodyclose // Dial owns the upgraded connection and closes failed responses.
	if err != nil {
		tcp.Close()
		return nil, err
	}
	return n.webSocketStream(ws, tcp, contact), nil
}
