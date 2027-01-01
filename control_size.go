package waysplice

import (
	"crypto/x509"
	"errors"
	"math"
	"time"

	"gopkg.d7z.net/waysplice/internal/cms"
	"gopkg.d7z.net/waysplice/internal/limits"
	"gopkg.d7z.net/waysplice/internal/protocol"
	"gopkg.d7z.net/waysplice/pki"

	lite "github.com/aperturerobotics/protobuf-go-lite"
)

const (
	maxPingFrame         = 32
	streamProbeSize      = 2048
	pongOverhead         = 64
	maxCircuitFrame      = 1024
	maxCircuitProbeFrame = 64
)

// SessionGrant.chain_der and Lookup.origin have one-byte tags. Budget for
// the full DER even when the session can supply part of the certificate set.
var maxDERField = protocol.MaxControlFrame - 1 - lite.SizeOfVarint(protocol.MaxControlFrame)

var maxGrantChain = maxDERField - (&protocol.SessionGrant{
	MaxIpSize: MaxIPPacketSize,
	Instance:  make([]byte, len(InstanceID{})),
}).SizeVT()

// A full IPv6 refresh with all prior hops is larger than a route query.
var maxLookupRecordAndSignature = func() int {
	target := protocol.Query{
		Id: make([]byte, queryIDSize), Expires: 1,
		Kind: protocol.Query_IPV6, Target: make([]byte, 16),
		RecheckIpv4: make([]uint32, maxLookupAnswers),
	}
	m := protocol.Lookup{
		Query:       make([]byte, target.SizeVT()),
		BudgetNanos: int64(queryLifetime),
		Visited:     make([]byte, (maxCircuitNodes-1)*len(PeerID{})),
	}
	return maxDERField - m.SizeVT()
}()

func introductionLimit(leaf *x509.Certificate) int {
	return maxLookupRecordAndSignature - lite.SizeBytesValue(1, pki.MaxSignatureSize(leaf.PublicKey))
}

// SizeError reports the object, measured size and allowed limit. Sizes are
// in bytes except for the number of advertised endpoints.
type SizeError = limits.Error

// CheckCredentialSize checks the TLS identity and grant chains independently.
// Either chain may be omitted for split issuance. Options.ValidateDeployment
// also checks the complete signed introduction.
func CheckCredentialSize(nodes, grants []*x509.Certificate) error {
	if len(nodes) == 0 && len(grants) == 0 {
		return errors.New("missing credential chain")
	}
	for _, item := range []struct {
		name  string
		chain []*x509.Certificate
		limit int
	}{
		{"identity chain", nodes, protocol.MaxControlFrame},
		{"grant chain", grants, maxGrantChain},
	} {
		size := 0
		for _, cert := range item.chain {
			if cert == nil {
				return errors.New("missing certificate")
			}
			size += len(cert.Raw)
		}
		if size > item.limit {
			return &SizeError{Object: item.name, Actual: size, Limit: item.limit}
		}
	}
	return nil
}

func (n *Node) checkControlCapacity(p *topologyView, cred *credentials) error {
	endpoints, _, err := n.introductionEndpoints(p, false)
	if err != nil {
		return err
	}
	intro := n.buildIntroduction(p, cred.identity, endpoints, math.MaxUint64, time.Now().Add(introductionLifetime))
	if _, err := intro.encodeCMS(p.cluster.Network(), cred.cmsSigner, false); err != nil {
		return err
	}
	var challenge [1 + probeNonceSize + maxCircuitNodes*len(PeerID{})]byte
	_, err = cms.Encode(p.cluster.Network(), "circuit-probe", challenge[:], cred.cmsSigner, false, protocol.MaxControlFrame)
	return err
}
