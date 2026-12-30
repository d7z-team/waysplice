package waysplice

import (
	"math/rand/v2"
	"net/netip"
	"slices"
	"time"
)

type peerRetry struct {
	next  time.Time
	delay time.Duration
	busy  bool
}

func (s *session) isKeepalivePeer() bool {
	peers := s.n.keepalive
	return peers[s.remoteIdentity.IPv4] != nil || peers[s.remoteIdentity.IPv6] != nil
}

func (s *session) isEntrypoint() bool {
	n := s.n
	return s.discloseToEndpoint || slices.Contains(n.o.Auth.TrustedEntrypoints, s.peer) ||
		slices.Contains(n.policy.Load().members[n.id].Links, s.peer)
}

// Only new connectivity or fresh contact information should bypass backoff.
func (n *Node) wakeKeepaliveLocked(addresses ...netip.Addr) {
	wake := false
	for _, ip := range addresses {
		if retry := n.keepalive[ip]; retry != nil {
			retry.next = time.Time{}
			wake = true
		}
	}
	if wake {
		select {
		case n.keepaliveWake <- struct{}{}:
		default:
		}
	}
}

// Linked and configured peers share a bounded dial queue. Resume at the
// first missed target so a group of unreachable neighbors cannot starve it.
func (n *Node) dialNeighborsLocked(next int) int {
	p := n.policy.Load()
	if n.state != running || !n.ready(p) {
		return next
	}
	links := p.members[n.id].Links
	now := time.Now()
	total := len(links) + len(n.o.KeepalivePeers)
	for offset := range total {
		index := (next + offset) % total
		if index < len(links) {
			id := links[index]
			if n.attempts[id] != nil || n.peerPathModeLocked(id) == Blocked || n.preferredSessionLocked(n.peers[id], false, nil) != nil {
				continue
			}
			select {
			case n.neighborDialSlots <- struct{}{}:
				n.startDialLocked(id, n.neighborDialSlots)
			default:
				return index
			}
			continue
		}
		ip := n.o.KeepalivePeers[index-len(links)]
		retry := n.keepalive[ip]
		if retry.busy {
			continue
		}
		id := n.ownerLocked(ip)
		if id == (PeerID{}) {
			if n.sessionCount == 0 {
				continue
			}
		} else {
			// A stable key keeps the retry budget independent of queue rotation.
			if ip.Is6() && n.keepalive[n.peerAddressesLocked(id).IPv4] != nil {
				continue
			}
			target := n.deliveryTargetLocked(id)
			if target.connected {
				*retry = peerRetry{}
				continue
			}
			if target.suspended || n.attempts[id] != nil || slices.Contains(links, id) || n.peerPathModeLocked(id) == Blocked {
				continue
			}
		}
		if now.Before(retry.next) {
			continue
		}
		if !n.tryTaskLocked(n.neighborDialSlots, func() {
			err := n.ConnectPeer(n.ctx, ip)
			n.mu.Lock()
			defer n.mu.Unlock()
			retry.busy = false
			if err == nil {
				*retry = peerRetry{}
			} else if !retry.next.IsZero() {
				retry.delay = min(directRetryDelay, max(2*time.Second, retry.delay*2))
				retry.next = time.Now().Add(retry.delay*3/4 + rand.N(retry.delay/4))
			}
		}) {
			return index
		}
		retry.busy, retry.next = true, now
	}
	return next
}

func (n *Node) maintain() {
	maintenance := time.NewTicker(n.o.MaintenanceInterval)
	defer maintenance.Stop()
	probes := time.NewTicker(n.o.Probe.scanInterval())
	defer probes.Stop()

	nextNeighbor := 0
	upkeep := func() {
		n.prunePaths()
		n.mu.Lock()
		if n.port != nil {
			n.port.tracker.Expire(time.Now())
		}
		nextNeighbor = n.dialNeighborsLocked(nextNeighbor)
		n.mu.Unlock()
	}
	upkeep()
	n.scanProbes()
	for {
		select {
		case <-n.ctx.Done():
			return
		case <-n.keepaliveWake:
			n.mu.Lock()
			nextNeighbor = n.dialNeighborsLocked(nextNeighbor)
			n.mu.Unlock()
		case <-n.uplinkChanged:
			n.scanProbes()
		case <-maintenance.C:
			upkeep()
		case <-probes.C:
			n.scanProbes()
		}
	}
}
