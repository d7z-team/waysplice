package waysplice

import (
	"crypto/sha256"
	"encoding/binary"
	"net/netip"
	"slices"
	"time"

	"gopkg.d7z.net/waysplice/internal/protocol"
)

// The first byte on each application stream selects its wire format.
const (
	opPing         byte = 0x01
	opHello        byte = 0x02
	opLookup       byte = 0x03
	opCircuit      byte = 0x04
	opIP           byte = 0x05
	opCircuitProbe byte = 0x06

	maxControlFrame = protocol.MaxControlFrame
	maxPathBytes    = 1 + maxCircuitNodes*len(PeerID{})
	helloHeader     = 8 + 1
	maxHelloHeader  = helloHeader + 16 + 2
	queryHeader     = 1 + 16 + 8 + 8
	// The last node receives a query with at most 15 preceding hops.
	maxQueryMetadata = queryHeader + len(PeerID{}) + 1 + (maxCircuitNodes-1)*len(PeerID{}) + 2
)

func (a advert) frame() []byte {
	b := make([]byte, 0, maxHelloHeader+len(a.Record))
	b = binary.BigEndian.AppendUint64(b, uint64(a.Seen))
	ip := a.Observed.Addr()
	switch {
	case !ip.IsValid():
		b = append(b, 0)
	case ip.Is4():
		b = append(b, 4)
	default:
		b = append(b, 6)
	}
	if ip.IsValid() {
		b = append(b, ip.AsSlice()...)
		b = binary.BigEndian.AppendUint16(b, a.Observed.Port())
	}
	return append(b, a.Record...)
}

func parseAdvert(b []byte) (advert, bool) {
	if len(b) < helloHeader || len(b) > maxControlFrame {
		return advert{}, false
	}
	a := advert{Seen: int64(binary.BigEndian.Uint64(b))}
	if a.Seen < 0 {
		return advert{}, false
	}
	family := b[8]
	b = b[helloHeader:]
	if family != 0 {
		size := 4
		if family == 6 {
			size = 16
		} else if family != 4 {
			return advert{}, false
		}
		if len(b) < size+2 {
			return advert{}, false
		}
		ip, _ := netip.AddrFromSlice(b[:size])
		a.Observed = netip.AddrPortFrom(ip, binary.BigEndian.Uint16(b[size:]))
		if ip.Is4In6() || a.Observed.Port() == 0 {
			return advert{}, false
		}
		b = b[size+2:]
	}
	if len(b) > 0 {
		a.Record = b
	}
	return a, true
}

func appendPath(b []byte, path []PeerID) []byte {
	b = append(b, byte(len(path)))
	for _, id := range path {
		b = append(b, id[:]...)
	}
	return b
}

func parsePath(b []byte) ([]PeerID, []byte) {
	if len(b) == 0 {
		return nil, nil
	}
	count := int(b[0])
	if count == 0 || count > maxCircuitNodes || len(b) < 1+count*len(PeerID{}) {
		return nil, nil
	}
	b = b[1:]
	path := make([]PeerID, count)
	for i := range path {
		path[i] = PeerID(b[:len(PeerID{})])
		if path[i] == (PeerID{}) || slices.Contains(path[:i], path[i]) {
			return nil, nil
		}
		b = b[len(PeerID{}):]
	}
	return path, b
}

const (
	lookupIPv4  byte = 1
	lookupIPv6  byte = 2
	lookupPeer  byte = 3
	lookupRoute byte = 4
)

func (q query) appendHeader(b []byte) []byte {
	var kind byte
	switch {
	case q.Route:
		kind = lookupRoute
	case q.Target != nil:
		kind = lookupPeer
	case q.IP.Is4():
		kind = lookupIPv4
	default:
		kind = lookupIPv6
	}
	b = append(b, kind)
	b = append(b, q.ID[:]...)
	b = binary.BigEndian.AppendUint64(b, uint64(q.Expires))
	b = binary.BigEndian.AppendUint64(b, uint64(q.Budget))
	if q.Target != nil {
		return append(b, q.Target[:]...)
	}
	return append(b, q.IP.AsSlice()...)
}

// The signature binds the full canonical CMS, independent of how each hop
// carries its certificates. Only the budget and path suffix may change.
func (q query) digest(cluster [sha256.Size]byte, record signedIntroduction) [sha256.Size]byte {
	q.Budget = 0
	origin := sha256.Sum256(record)
	var input [2*sha256.Size + queryHeader + 2*len(PeerID{})]byte
	b := append(input[:0], cluster[:]...)
	b = append(b, origin[:]...)
	b = q.appendHeader(b)
	b = append(b, q.Visited[0][:]...)
	return sha256.Sum256(b)
}

func (q query) frame() []byte {
	if len(q.Visited) == 0 || len(q.Visited) >= maxCircuitNodes || len(q.Origin) == 0 || len(q.Signature) == 0 || q.Budget <= 0 ||
		(q.Target != nil) == q.IP.IsValid() || q.Route && q.Target == nil || q.IP.Is4In6() || q.IP.Zone() != "" {
		return nil
	}
	size := queryHeader + 1 + len(q.Visited)*len(PeerID{}) + 2 + len(q.Origin) + len(q.Signature)
	if q.Target != nil {
		size += len(PeerID{})
	} else {
		size += q.IP.BitLen() / 8
	}
	if size > maxControlFrame {
		return nil
	}
	b := q.appendHeader(make([]byte, 0, size))
	b = appendPath(b, q.Visited)
	b = binary.BigEndian.AppendUint16(b, uint16(len(q.Signature)))
	b = append(b, q.Signature...)
	return append(b, q.Origin...)
}

func parseQuery(b []byte) (query, bool) {
	if len(b) < queryHeader || len(b) > maxControlFrame {
		return query{}, false
	}
	kind := b[0]
	q := query{ID: [16]byte(b[1:17]), Expires: int64(binary.BigEndian.Uint64(b[17:25])), Budget: time.Duration(binary.BigEndian.Uint64(b[25:]))}
	b = b[queryHeader:]
	if q.Expires <= 0 || q.Budget <= 0 {
		return query{}, false
	}
	switch kind {
	case lookupIPv4, lookupIPv6:
		size := 4
		if kind == lookupIPv6 {
			size = 16
		}
		if len(b) < size {
			return query{}, false
		}
		q.IP, _ = netip.AddrFromSlice(b[:size])
		if q.IP.Is4In6() {
			return query{}, false
		}
		b = b[size:]
	case lookupPeer, lookupRoute:
		if len(b) < len(PeerID{}) {
			return query{}, false
		}
		target := PeerID(b[:len(PeerID{})])
		if target == (PeerID{}) {
			return query{}, false
		}
		q.Target = &target
		q.Route = kind == lookupRoute
		b = b[len(PeerID{}):]
	default:
		return query{}, false
	}
	q.Visited, b = parsePath(b)
	if len(q.Visited) >= maxCircuitNodes || len(b) < 2 {
		return query{}, false
	}
	size := int(binary.BigEndian.Uint16(b))
	b = b[2:]
	if size == 0 || size >= len(b) {
		return query{}, false
	}
	q.Signature = b[:size:size]
	q.Origin = b[size:]
	return q, true
}

func (r lookupReply) frame() []byte {
	if len(r.path) == 0 {
		return r.record
	}
	b := appendPath(make([]byte, 0, 1+len(r.path)*len(PeerID{})+len(r.record)), r.path)
	return append(b, r.record...)
}
