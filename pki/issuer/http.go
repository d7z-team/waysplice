package issuer

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"gopkg.d7z.net/waysplice/internal/pkihttp"
)

// Handler exposes bounded challenges, renewal, installation confirmation and the full CRL.
// The caller owns HTTP timeouts, TLS termination and the Maintain lifecycle.
func (s *Store) Handler() http.Handler {
	var mu sync.Mutex
	tokens := map[string]time.Time{}
	slots := make(chan struct{}, 8)
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/challenge", func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		now := time.Now()
		if len(tokens) >= 4096 {
			for token, until := range tokens {
				if !now.Before(until) {
					delete(tokens, token)
				}
			}
		}
		if len(tokens) >= 4096 {
			http.Error(w, "challenge capacity reached", http.StatusTooManyRequests)
			return
		}
		token := rand.Text()
		tokens[token] = now.Add(2 * time.Minute)
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(token)
	})
	for _, action := range []string{"renew", "confirm"} {
		mux.HandleFunc("POST /v1/"+action+"/{role}", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			role := r.PathValue("role")
			if role != pkihttp.Identity && role != pkihttp.Grant {
				http.NotFound(w, r)
				return
			}
			var req pkihttp.Request
			dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, pkihttp.MaxMessage))
			dec.DisallowUnknownFields()
			if dec.Decode(&req) != nil || dec.Decode(new(any)) != io.EOF {
				http.Error(w, "invalid certificate request", http.StatusBadRequest)
				return
			}
			_, binding, err := req.Verify(action, role)
			if err != nil {
				http.Error(w, "invalid proof", http.StatusForbidden)
				return
			}
			mu.Lock()
			until := tokens[binding.Challenge]
			delete(tokens, binding.Challenge)
			mu.Unlock()
			if !time.Now().Before(until) {
				http.Error(w, "invalid challenge", http.StatusForbidden)
				return
			}
			var data []byte
			if action == "renew" {
				data, err = s.renew(r.Context(), req, role)
			} else {
				err = s.confirm(r.Context(), req, role)
				data = []byte("{}\n")
			}
			if err != nil {
				code := http.StatusServiceUnavailable
				if errors.Is(err, ErrDenied) {
					code = http.StatusForbidden
				} else if errors.Is(err, ErrCannotExtend) || errors.Is(err, ErrUnconfirmed) {
					code = http.StatusConflict
				}
				http.Error(w, http.StatusText(code), code)
				return
			}
			w.Header().Set("Content-Type", "application/x-pem-file")
			if action == "confirm" {
				w.Header().Set("Content-Type", "application/json")
			}
			_, _ = w.Write(data)
		})
	}
	mux.HandleFunc("GET /v1/crls/{fingerprint}", func(w http.ResponseWriter, r *http.Request) {
		if r.PathValue("fingerprint") != pkihttp.Fingerprint(s.authority.Chain[0].Raw) {
			http.NotFound(w, r)
			return
		}
		snapshot, err := s.currentCRL(r.Context(), false)
		if err != nil {
			http.Error(w, "CRL unavailable", http.StatusServiceUnavailable)
			return
		}
		list := snapshot.list
		seconds := max(0, min(60, int(time.Until(list.NextUpdate).Seconds())))
		w.Header().Set("Cache-Control", fmt.Sprintf("public, max-age=%d, must-revalidate", seconds))
		w.Header().Set("ETag", snapshot.etag)
		w.Header().Set("Expires", list.NextUpdate.UTC().Format(http.TimeFormat))
		w.Header().Set("Content-Type", "application/pkix-crl")
		http.ServeContent(w, r, "list.crl", list.ThisUpdate, bytes.NewReader(list.Raw))
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
			mux.ServeHTTP(w, r)
		default:
			http.Error(w, "certificate service busy", http.StatusTooManyRequests)
		}
	})
}
