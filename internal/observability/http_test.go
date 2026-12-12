// SPDX-License-Identifier: GPL-3.0-only

package observability

import (
	"blustone-transport/internal/session"
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestRequestAndServiceLogsAreUsefulWithoutAnalyticsAndExcludeSecrets(t *testing.T) {
	var output bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&output, nil))
	summary := NewSummary(log)
	key := bytes.Repeat([]byte{71}, 48)
	token := "synthetic-token-must-never-appear"
	h := summary.Wrap(HTTP(log, map[string]bool{"/known": true}, false, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		Session(r, key, token)
		Rate(r, session.RateDecision{Enabled: true, Allowed: false, Count: 2, Limit: 2, WindowMS: 60000, ResultCode: 26}, nil)
		Replay(r, "cached")
		BackendDuration(r, 3*time.Millisecond)
		Result(w, 26)
		w.Write([]byte("ok"))
	})))
	r := httptest.NewRequest("POST", "/unknown-secret-path?otp=secret-query", strings.NewReader("secret-body"))
	r.Header.Set("PV-AccessToken", token)
	r.Header.Set("PV-Signature", "secret-signature")
	r.Header.Set("X-Request-ID", token)
	h.ServeHTTP(httptest.NewRecorder(), r)
	summary.Emit()
	summary.Emit()
	text := output.String()
	for _, secret := range []string{token, "secret-query", "secret-body", "secret-signature", "unknown-secret-path"} {
		if strings.Contains(text, secret) {
			t.Fatal("secret leaked to logs")
		}
	}
	decoder := json.NewDecoder(strings.NewReader(text))
	var request, first, second map[string]any
	if decoder.Decode(&request) != nil || decoder.Decode(&first) != nil || decoder.Decode(&second) != nil {
		t.Fatal("logs not JSON")
	}
	if request["route"] != "unmatched" || request["status"] != float64(200) || request["result_code"] != float64(26) || request["rate_limit"] != "rejected" || len(request["session_id"].(string)) != 32 {
		t.Fatal("missing request diagnostics", request)
	}
	if first["requests"] != float64(1) || first["rate_limited"] != float64(1) || first["replay_hits"] != float64(1) || first["response_bytes"] != float64(2) || second["requests"] != float64(0) {
		t.Fatal("bad interval summaries", first, second)
	}
}

func TestSessionPseudonymsAreStableAndHealthIsExcluded(t *testing.T) {
	var output bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&output, nil))
	summary := NewSummary(log)
	h := summary.Wrap(HTTP(log, map[string]bool{"/known": true}, false, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		Session(r, bytes.Repeat([]byte{72}, 48), "same-token")
		w.WriteHeader(204)
	})))
	for _, path := range []string{"/known", "/known", "/healthz"} {
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("POST", path, nil))
	}
	summary.Emit()
	decoder := json.NewDecoder(&output)
	var a, b, total map[string]any
	_ = decoder.Decode(&a)
	_ = decoder.Decode(&b)
	_ = decoder.Decode(&total)
	if a["session_id"] != b["session_id"] || total["requests"] != float64(2) {
		t.Fatal("unstable session id or health included")
	}
}
