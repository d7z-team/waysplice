// Package issuerhttp exposes the public renewal and CRL endpoints of one issuer.
package issuerhttp

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"gopkg.d7z.net/waysplice/pki/issuer"
	"gopkg.d7z.net/waysplice/pki/renewal"

	"golang.org/x/time/rate"
)

// Handler mounts bounded, idempotent renewal and signed CRL publication.
func Handler(store *issuer.Store) http.Handler {
	slots := make(chan struct{}, 8)
	limiter := rate.NewLimiter(100, 200)
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/renew", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		var req renewal.Request
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, renewal.MaxMessage))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&req) != nil || decoder.Decode(new(any)) != io.EOF {
			http.Error(w, "invalid renewal request", http.StatusBadRequest)
			return
		}
		result, err := store.Renew(r.Context(), req)
		if err != nil {
			code := http.StatusServiceUnavailable
			if errors.Is(err, issuer.ErrDenied) {
				code = http.StatusForbidden
			} else if errors.Is(err, issuer.ErrExpired) || errors.Is(err, issuer.ErrCannotExtend) {
				code = http.StatusConflict
			}
			http.Error(w, http.StatusText(code), code)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(result)
	})
	mux.HandleFunc("GET /v1/crl", func(w http.ResponseWriter, r *http.Request) {
		snapshot, err := store.Snapshot(r.Context(), false)
		if err != nil {
			http.Error(w, "CRL unavailable", http.StatusServiceUnavailable)
			return
		}
		seconds := max(0, min(60, int(time.Until(snapshot.NextUpdate).Seconds())))
		w.Header().Set("Cache-Control", fmt.Sprintf("public, max-age=%d, must-revalidate", seconds))
		w.Header().Set("ETag", snapshot.ETag)
		w.Header().Set("Content-Type", "application/pkix-crl")
		http.ServeContent(w, r, "list.crl", snapshot.ThisUpdate, bytes.NewReader(snapshot.DER))
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !limiter.Allow() {
			http.Error(w, "certificate service rate exceeded", http.StatusTooManyRequests)
			return
		}
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
			mux.ServeHTTP(w, r)
		default:
			http.Error(w, "certificate service busy", http.StatusTooManyRequests)
		}
	})
}
