// SPDX-License-Identifier: GPL-3.0-only

package observability

import (
	"context"
	"log/slog"
	"net/http"
	"sync"
	"time"
)

// Summary retains bounded interval aggregates only; it never keeps per-session
// maps or raw events. It works without any collector, dashboard or metrics DB.
type Summary struct {
	sync.Mutex
	log                                                     *slog.Logger
	started                                                 time.Time
	requests, bytes, failures, limited, replays, recoveries int64
	duration                                                int64
}

func NewSummary(log *slog.Logger) *Summary { return &Summary{log: log, started: time.Now()} }
func (s *Summary) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r, f := withFields(r)
		rw := &response{ResponseWriter: w, fields: f}
		start := time.Now()
		defer func() {
			if r.URL.Path == "/healthz" || r.URL.Path == "/readyz" {
				return
			}
			f.Lock()
			failure := (f.hasResult && f.result > 1) || rw.status >= 400
			limited := f.rate == "rejected"
			replayed := f.replay == "cached"
			recovery := f.replay == "recovery"
			f.Unlock()
			s.Lock()
			defer s.Unlock()
			s.requests++
			s.bytes += rw.bytes
			s.duration += time.Since(start).Milliseconds()
			if failure {
				s.failures++
			}
			if limited {
				s.limited++
			}
			if replayed {
				s.replays++
			}
			if recovery {
				s.recoveries++
			}
		}()
		next.ServeHTTP(rw, r)
	})
}
func (s *Summary) Emit() {
	s.Lock()
	defer s.Unlock()
	now := time.Now()
	s.log.Info("service_summary", "schema_version", 1, "interval_ms", now.Sub(s.started).Milliseconds(), "requests", s.requests, "response_bytes", s.bytes, "failures", s.failures, "rate_limited", s.limited, "replay_hits", s.replays, "recovery_responses", s.recoveries, "request_duration_ms_total", s.duration)
	s.started = now
	s.requests = 0
	s.bytes = 0
	s.failures = 0
	s.limited = 0
	s.replays = 0
	s.recoveries = 0
	s.duration = 0
}
func (s *Summary) Run(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.Emit()
		}
	}
}
