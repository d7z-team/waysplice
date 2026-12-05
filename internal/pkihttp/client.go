// Package pkihttp implements certificate service transport and revocation evidence.
package pkihttp

import (
	"bytes"
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"gopkg.d7z.net/waysplice/pki"
	"gopkg.d7z.net/waysplice/pki/renewal"
)

// ResponseError preserves the HTTP status for renewal recovery decisions.
type ResponseError struct {
	Path string
	Code int
}

func (e *ResponseError) Error() string {
	return fmt.Sprintf("%s: HTTP %d %s", e.Path, e.Code, http.StatusText(e.Code))
}

var ErrMeshUnavailable = errors.New("certificate service mesh path unavailable")

const (
	requestTimeout = 15 * time.Second
	meshTimeout    = 2 * time.Second
)

type ClientOptions struct {
	HostDial func(context.Context, string, string) (net.Conn, error)
	MeshDial func(context.Context, netip.AddrPort) (net.Conn, error)
	Roots    *x509.CertPool
}

type certificateTransport struct {
	host, mesh *http.Transport
	meshDial   func(context.Context, netip.AddrPort) (net.Conn, error)
}

func NewClient(options ClientOptions) *http.Client {
	roots := options.Roots
	if roots != nil {
		roots = roots.Clone()
	}
	transport := &certificateTransport{
		host:     &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}, TLSHandshakeTimeout: 10 * time.Second, IdleConnTimeout: 30 * time.Second, MaxResponseHeaderBytes: 32 << 10},
		mesh:     &http.Transport{IdleConnTimeout: 30 * time.Second, MaxResponseHeaderBytes: 32 << 10},
		meshDial: options.MeshDial,
	}
	hostDial := options.HostDial
	if hostDial == nil {
		hostDial = (&net.Dialer{}).DialContext
	}
	// Transport can keep a dial alive after the originating request is canceled.
	transport.host.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		ctx, cancel := context.WithTimeout(ctx, requestTimeout)
		defer cancel()
		return hostDial(ctx, network, address)
	}
	transport.mesh.DialContext = func(ctx context.Context, _, address string) (net.Conn, error) {
		ctx, cancel := context.WithTimeout(ctx, meshTimeout)
		defer cancel()
		ap, err := netip.ParseAddrPort(address)
		if err != nil {
			return nil, err
		}
		return transport.meshDial(ctx, ap)
	}
	return &http.Client{
		Transport: transport, Timeout: requestTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func (t *certificateTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if !pki.ValidCRLURL(req.URL.String()) {
		return nil, errors.New("invalid certificate service URL")
	}
	if req.URL.Scheme == "https" {
		return t.host.RoundTrip(req)
	}
	if t.meshDial == nil {
		return nil, ErrMeshUnavailable
	}
	ctx, cancel := context.WithTimeout(req.Context(), meshTimeout)
	response, err := t.mesh.RoundTrip(req.Clone(ctx))
	if err != nil {
		cancel()
		return nil, err
	}
	response.Body = &cancelBody{ReadCloser: response.Body, cancel: cancel}
	return response, nil
}

type cancelBody struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (b *cancelBody) Close() error { defer b.cancel(); return b.ReadCloser.Close() }

func (t *certificateTransport) CloseIdleConnections() {
	t.host.CloseIdleConnections()
	t.mesh.CloseIdleConnections()
}

// AttemptContext reserves part of the remaining deadline for later endpoints.
func AttemptContext(ctx context.Context, remaining int) (context.Context, context.CancelFunc) {
	budget := requestTimeout
	if deadline, ok := ctx.Deadline(); ok {
		budget = time.Until(deadline) / time.Duration(remaining)
	}
	return context.WithTimeout(ctx, budget)
}

// Renew retrieves the one committed successor from the first available service.
func Renew(ctx context.Context, client *http.Client, bases []string, key crypto.Signer, issuer, target []byte) (renewal.Response, string, error) {
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	req, err := renewal.NewRequest(key, issuer, target)
	if err != nil {
		return renewal.Response{}, "", err
	}
	payload, err := json.Marshal(req)
	if err != nil {
		return renewal.Response{}, "", err
	}
	var lastErr error
	var selected string
	for i, base := range bases {
		selected = base
		attempt, stop := AttemptContext(ctx, len(bases)-i)
		request, err := http.NewRequestWithContext(attempt, http.MethodPost, base+"/v1/renew", bytes.NewReader(payload))
		if err != nil {
			stop()
			return renewal.Response{}, base, err
		}
		request.Header.Set("Content-Type", "application/json")
		response, err := client.Do(request)
		var data []byte
		if err == nil {
			if response.StatusCode != http.StatusOK {
				err = &ResponseError{Path: request.URL.Path, Code: response.StatusCode}
			} else {
				data, err = io.ReadAll(io.LimitReader(response.Body, renewal.MaxMessage+1))
				if len(data) > renewal.MaxMessage {
					err = fmt.Errorf("%s: response exceeds %d bytes", request.URL.Path, renewal.MaxMessage)
				}
			}
			_ = response.Body.Close()
		}
		stop()
		if err == nil {
			var response renewal.Response
			if err = json.Unmarshal(data, &response); err == nil && len(response.Chain) > 0 {
				return response, base, nil
			}
			if err == nil {
				err = errors.New("empty renewal chain")
			}
		}
		lastErr = err
		var status *ResponseError
		if ctx.Err() != nil || errors.As(err, &status) && status.Code < 500 && status.Code != http.StatusRequestTimeout && status.Code != http.StatusTooManyRequests {
			break
		}
	}
	return renewal.Response{}, selected, lastErr
}

func CRLURL(service string) string { return strings.TrimRight(service, "/") + "/v1/crl" }

func NormalizeServiceURLs(urls []string) ([]string, error) {
	var normalized []string
	for _, raw := range urls {
		base := strings.TrimRight(strings.TrimSpace(raw), "/")
		if !pki.ValidCRLURL(base) || strings.ContainsAny(base, "?#") {
			return nil, errors.New("expected HTTPS or numeric mesh HTTP service URLs without credentials, query or fragment")
		}
		if !slices.Contains(normalized, base) {
			normalized = append(normalized, base)
		}
	}
	return normalized, nil
}
