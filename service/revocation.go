package service

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"maps"
	"sync/atomic"
	"time"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/internal/limits"
)

type denyList struct {
	peers        map[waysplice.PeerID]bool
	certificates map[string]bool
}

type trustPolicy struct {
	active atomic.Pointer[denyList]
}

func (r *trustPolicy) check(ctx context.Context, check waysplice.ChainCheck) (time.Time, error) {
	list := r.active.Load()
	if list.peers[check.Member] {
		return time.Time{}, fmt.Errorf("blocked peer %s", check.Member)
	}
	for _, cert := range check.Chain {
		if list.certificates[string(cert.Raw)] {
			return time.Time{}, fmt.Errorf("blocked certificate %s serial %s", cert.Issuer, cert.SerialNumber)
		}
	}
	return time.Time{}, ctx.Err()
}

func (t trustSettings) deniedPeers() (map[waysplice.PeerID]bool, error) {
	peers := make(map[waysplice.PeerID]bool, len(t.DenyPeers))
	for _, peer := range t.DenyPeers {
		if peer == (waysplice.PeerID{}) {
			return nil, errors.New("trust.deny_peers: empty PeerID")
		}
		peers[peer] = true
	}
	return peers, nil
}

func (r *trustPolicy) load(c *settings) (bool, error) {
	peers, err := c.Trust.deniedPeers()
	if err != nil {
		return false, err
	}
	list := denyList{peers: peers, certificates: make(map[string]bool)}
	for i, value := range c.Trust.DenyCertificates {
		cert, err := c.deniedCertificate(i, value)
		if err != nil {
			return false, err
		}
		list.certificates[string(cert.Raw)] = true
	}
	old := r.active.Load()
	if old != nil && maps.Equal(old.peers, list.peers) && maps.Equal(old.certificates, list.certificates) {
		return false, nil
	}
	r.active.Store(&list)
	return true, nil
}

func (c *settings) deniedCertificate(i int, value string) (*x509.Certificate, error) {
	name := fmt.Sprintf("trust.deny_certificates[%d]", i)
	data, err := c.readPEM(value, limits.CertificateFile)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return parseCertificate(name, data)
}
