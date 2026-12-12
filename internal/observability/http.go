// SPDX-License-Identifier: GPL-3.0-only

// Package observability emits structured, allowlisted request diagnostics and
// bounded service summaries. Log collection and dashboards are optional readers.
package observability

import (
	"crypto/rand"
	"encoding/hex"
	"log/slog"
	"net/http"
	"regexp"
	"time"
)

var validID = regexp.MustCompile(`^[a-f0-9]{32}$`)

func RequestID(r *http.Request, trust bool) string {
	if trust && validID.MatchString(r.Header.Get("X-Request-ID")) {
		return r.Header.Get("X-Request-ID")
	}
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("request ID entropy unavailable")
	}
	return hex.EncodeToString(b[:])
}

type response struct {
	http.ResponseWriter
	status int
	bytes  int64
	fields *fields
}

func (w *response) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
		w.ResponseWriter.WriteHeader(status)
	}
}
func (w *response) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.WriteHeader(200)
	}
	n, err := w.ResponseWriter.Write(b)
	w.bytes += int64(n)
	return n, err
}

// Known routes only: raw URLs, query strings, bodies and credentials are never
// included. Debug verbosity does not relax this allowlist.
func HTTP(log *slog.Logger, routes map[string]bool, trustID bool, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r, f := withFields(r)
		id := RequestID(r, trustID)
		r.Header.Set("X-Request-ID", id)
		w.Header().Set("X-Request-ID", id)
		start := time.Now()
		rw := &response{ResponseWriter: w, fields: f}
		defer func() {
			if recover() != nil {
				http.Error(rw, "internal error", 500)
			}
			if r.URL.Path == "/healthz" || r.URL.Path == "/readyz" {
				return
			}
			route := "unmatched"
			if routes[r.URL.Path] {
				route = r.URL.Path
			}
			status := rw.status
			if status == 0 {
				status = 200
			}
			method := r.Method
			switch method {
			case "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS":
			default:
				method = "other"
			}
			attrs := []any{"schema_version", 1, "request_id", id, "route", route, "method", method, "status", status, "duration_ms", time.Since(start).Milliseconds(), "request_bytes", r.ContentLength, "response_bytes", rw.bytes}
			attrs = append(attrs, f.attributes()...)
			log.Info("http_request", attrs...)
		}()
		next.ServeHTTP(rw, r)
	})
}

// ServerErrors excludes unstructured server diagnostics (which can contain
// remote addresses). It emits a stable event instead, without secret payloads.
type ServerErrors struct{ Log *slog.Logger }

func (s ServerErrors) Write(p []byte) (int, error) {
	s.Log.Warn("http_server_error", "code", "connection_error")
	return len(p), nil
}
