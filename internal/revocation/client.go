// Package revocation checks signed OCSP responses and complete CRLs over the host network.
package revocation

import (
	"context"
	"net"
	"net/http"
	"time"
)

const requestTimeout = 15 * time.Second

func NewClient(dial func(context.Context, string, string) (net.Conn, error)) *http.Client {
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	tr := &http.Transport{
		TLSHandshakeTimeout: 10 * time.Second, IdleConnTimeout: 30 * time.Second,
		MaxResponseHeaderBytes: 32 << 10,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			// A pooled dial can outlive the initiating request.
			ctx, cancel := context.WithTimeout(ctx, requestTimeout)
			defer cancel()
			return dial(ctx, network, address)
		},
	}
	return &http.Client{
		Transport: tr, Timeout: requestTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}
