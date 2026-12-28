package service

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"time"

	"gopkg.d7z.net/waysplice/internal/packet"
	"gopkg.d7z.net/waysplice/service/localapi"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

func (s *Service) serveTraceroute(w http.ResponseWriter, r *http.Request) {
	ip, err := netip.ParseAddr(r.URL.Query().Get("ip"))
	local := s.node.Addresses()
	if err != nil || !s.node.Cluster().ValidPrimary(ip) || ip == local.IPv4 || ip == local.IPv6 {
		http.Error(w, "traceroute requires a remote member primary IP. Use lookup to find a gateway or VIP member", http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	if err := s.node.ConnectPeer(ctx, ip); err != nil {
		http.Error(w, fmt.Sprintf("connect to %s: %v", ip, err), http.StatusServiceUnavailable)
		return
	}
	peer, _ := s.node.LookupPeer(ip)
	path, ok := s.node.PreferredPath(peer)
	if !ok || ip != path.Addresses.IPv4 && ip != path.Addresses.IPv6 {
		http.Error(w, "authenticated path no longer available", http.StatusServiceUnavailable)
		return
	}
	dst := path.Endpoint.Addr()
	if path.FirstHop != nil {
		dst = path.FirstHop.Endpoint.Addr()
	}
	if !dst.IsValid() || dst.IsUnspecified() || dst.IsMulticast() {
		http.Error(w, "path has no physical endpoint", http.StatusServiceUnavailable)
		return
	}

	trace, err := s.openTraceSocket(ctx, dst)
	if err != nil {
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	defer trace.Close()

	w.Header().Set("Content-Type", "application/x-ndjson")
	enc, controller := json.NewEncoder(w), http.NewResponseController(w)
	send := func(event localapi.TraceEvent) error {
		if err := enc.Encode(event); err != nil {
			return err
		}
		return controller.Flush()
	}
	if send(localapi.TraceEvent{Path: &path}) != nil {
		return
	}
	if err := trace.run(ctx, send); err != nil {
		_ = send(localapi.TraceEvent{Error: err.Error()})
	}
}

type traceSocket struct {
	net.PacketConn
	dst         netip.Addr
	echo        icmp.Type
	setHopLimit func(int) error
	buf         [2048]byte
}

func (s *Service) openTraceSocket(ctx context.Context, dst netip.Addr) (*traceSocket, error) {
	network := "ip4:1"
	if dst.Is6() {
		network = "ip6:58"
	}
	lc := net.ListenConfig{Control: s.config.host.SocketControl}
	conn, err := lc.ListenPacket(ctx, network, "")
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			err = fmt.Errorf("the service needs raw ICMP permission (CAP_NET_RAW on Linux): %w", err)
		}
		return nil, err
	}
	trace := &traceSocket{PacketConn: conn, dst: dst}
	if dst.Is4() {
		trace.echo = ipv4.ICMPTypeEcho
		trace.setHopLimit = ipv4.NewPacketConn(conn).SetTTL
	} else {
		trace.echo = ipv6.ICMPTypeEchoRequest
		trace.setHopLimit = ipv6.NewPacketConn(conn).SetHopLimit
	}
	return trace, nil
}

func (s *traceSocket) run(ctx context.Context, send func(localapi.TraceEvent) error) error {
	stop := context.AfterFunc(ctx, func() { s.Close() })
	defer stop()

	var nonce [12]byte
	rand.Read(nonce[:])
	echo := &icmp.Echo{ID: int(binary.BigEndian.Uint16(nonce[:2])), Data: nonce[4:]}
	seq := binary.BigEndian.Uint16(nonce[2:4])
	request := icmp.Message{Type: s.echo, Body: echo}
	for ttl := 1; ttl <= 30; ttl++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := s.setHopLimit(ttl); err != nil {
			return fmt.Errorf("set hop limit: %w", err)
		}
		echo.Seq = int(seq + uint16(ttl))
		payload, err := request.Marshal(nil)
		if err != nil {
			return err
		}
		hop, err := s.probe(ctx, payload)
		if err != nil {
			return err
		}
		hop.TTL = ttl
		if err := send(localapi.TraceEvent{Hop: &hop}); err != nil {
			return err
		}
		if hop.Status == "reached" || hop.Status == "unreachable" {
			break
		}
	}
	return nil
}

func (s *traceSocket) probe(ctx context.Context, payload []byte) (localapi.TraceHop, error) {
	target := &net.IPAddr{IP: s.dst.AsSlice(), Zone: s.dst.Zone()}
	start := time.Now()
	if err := s.SetDeadline(start.Add(500 * time.Millisecond)); err != nil {
		return localapi.TraceHop{}, err
	}
	if _, err := s.WriteTo(payload, target); err != nil {
		return localapi.TraceHop{}, err
	}
	for {
		n, addr, err := s.ReadFrom(s.buf[:])
		if ctx.Err() != nil {
			return localapi.TraceHop{}, ctx.Err()
		}
		if errors.Is(err, os.ErrDeadlineExceeded) {
			return localapi.TraceHop{Status: "timeout"}, nil
		}
		if err != nil {
			return localapi.TraceHop{}, err
		}
		from := addr.(*net.IPAddr)
		src, _ := netip.AddrFromSlice(from.IP)
		src = src.Unmap().WithZone(from.Zone)
		if status, code := s.matchReply(s.buf[:n], src, payload); status != "" {
			return localapi.TraceHop{Status: status, Code: code, Address: src, RTT: time.Since(start)}, nil
		}
	}
}

func (s *traceSocket) matchReply(data []byte, src netip.Addr, probe []byte) (string, int) {
	proto := s.echo.Protocol()
	msg, err := icmp.ParseMessage(proto, data)
	if err != nil {
		return "", 0
	}
	var quote []byte
	status := "hop"
	switch body := msg.Body.(type) {
	case *icmp.Echo:
		if (msg.Type == ipv4.ICMPTypeEchoReply || msg.Type == ipv6.ICMPTypeEchoReply) &&
			msg.Code == 0 && src == s.dst && bytes.Equal(data[4:], probe[4:]) {
			return "reached", 0
		}
		return "", 0
	case *icmp.TimeExceeded:
		if msg.Code != 0 {
			return "", 0
		}
		quote = body.Data
	case *icmp.DstUnreach:
		quote, status = body.Data, "unreachable"
	default:
		return "", 0
	}
	// RFC 4884 pads short datagrams to 128 bytes before the ICMP extensions.
	if len(quote) >= 128 {
		size := int(binary.BigEndian.Uint16(quote[2:]))
		if s.dst.Is6() {
			size = ipv6.HeaderLen + int(binary.BigEndian.Uint16(quote[4:]))
		}
		quote = quote[:min(size, len(quote))]
	}
	_, original, ok := packet.Addresses(quote, true)
	if !ok || original != s.dst.WithZone("") {
		return "", 0
	}
	// A router may quote only the Echo header. The kernel fills the ICMPv6 checksum.
	p := packet.Transport(quote)
	if p.Proto != byte(proto) || p.Later || len(p.Data) < 8 || len(p.Data) > len(probe) ||
		!bytes.Equal(p.Data[:2], probe[:2]) || !bytes.Equal(p.Data[4:], probe[4:len(p.Data)]) {
		return "", 0
	}
	return status, msg.Code
}
