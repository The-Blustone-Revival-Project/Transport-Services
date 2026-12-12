// SPDX-License-Identifier: GPL-3.0-only

package observability

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"sync"
	"time"

	"blustone-transport/internal/session"
)

type fieldsKey struct{}
type fields struct {
	// The outer summary and inner HTTP logger share these markers. They retain
	// only allowlisted diagnostics, never request/response bodies or credentials.
	sync.Mutex
	session                    string
	result                     int
	hasResult                  bool
	replay, rate               string
	backendMS, replayWaitMS    int64
	rateCount, rateLimit       int
	rateWindowMS, retryAfterMS int64
}

func withFields(r *http.Request) (*http.Request, *fields) {
	if f, ok := r.Context().Value(fieldsKey{}).(*fields); ok {
		return r, f
	}
	f := &fields{replay: "disabled", rate: "not_applicable"}
	return r.WithContext(context.WithValue(r.Context(), fieldsKey{}, f)), f
}
func edit(r *http.Request, change func(*fields)) {
	if f, ok := r.Context().Value(fieldsKey{}).(*fields); ok {
		f.Lock()
		defer f.Unlock()
		change(f)
	}
}

// Session attaches a purpose-separated, keyed pseudonym, never the token,
// protocol MAC or storage hash. One context has the same ID on every adapter.
func Session(r *http.Request, key []byte, token string) {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("blustone-observability-session-v1\x00"))
	mac.Write([]byte(token))
	id := hex.EncodeToString(mac.Sum(nil)[:16])
	edit(r, func(f *fields) { f.session = id; f.rate = "disabled" })
}

// Rate records the admission decision; it does not enforce the quota itself.
func Rate(r *http.Request, d session.RateDecision, err error) {
	edit(r, func(f *fields) {
		f.rate = "allowed"
		if !d.Enabled {
			f.rate = "disabled"
		}
		if !d.Allowed {
			f.rate = "rejected"
		}
		if err != nil {
			f.rate = "error"
		}
		f.rateCount = d.Count
		f.rateLimit = d.Limit
		f.rateWindowMS = d.WindowMS
		f.retryAfterMS = d.RetryAfterMS
	})
}
func Recovery(r *http.Request) {
	edit(r, func(f *fields) { f.rate = "bypassed_recovery"; f.replay = "recovery" })
}
func Replay(r *http.Request, state string) {
	switch state {
	case "owner", "cached", "completed", "recovery", "error", "waiting":
		edit(r, func(f *fields) { f.replay = state })
	}
}
func BackendDuration(r *http.Request, d time.Duration) {
	edit(r, func(f *fields) { f.backendMS = d.Milliseconds() })
}
func ReplayWait(r *http.Request, d time.Duration) {
	edit(r, func(f *fields) { f.replayWaitMS = d.Milliseconds() })
}

// Result annotates the allowlisted log event without capturing a response body.
func Result(w http.ResponseWriter, code int) {
	if target, ok := w.(interface{ SetResult(int) }); ok {
		target.SetResult(code)
	}
}
func (w *response) SetResult(code int) {
	if w.fields != nil {
		w.fields.Lock()
		w.fields.result = code
		w.fields.hasResult = true
		w.fields.Unlock()
	}
}
func (f *fields) attributes() []any {
	f.Lock()
	defer f.Unlock()
	out := []any{"authenticated", f.session != "", "replay", f.replay, "rate_limit", f.rate, "backend_ms", f.backendMS, "replay_wait_ms", f.replayWaitMS}
	if f.session != "" {
		out = append(out, "session_id", f.session)
	}
	if f.hasResult {
		out = append(out, "result_code", f.result)
	}
	if f.rate == "allowed" || f.rate == "rejected" {
		out = append(out, "rate_count", f.rateCount, "rate_limit_requests", f.rateLimit, "rate_window_ms", f.rateWindowMS, "retry_after_ms", f.retryAfterMS)
	}
	return out
}
