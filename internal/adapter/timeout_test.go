// SPDX-License-Identifier: GPL-3.0-only

package adapter

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestBackendTimeoutConfiguration(t *testing.T) {
	for _, value := range []string{"0s", "-1s", "bad", "6m", "1us"} {
		if _, err := New(Config{BackendTimeout: value}, noSessions{}, slog.New(slog.NewTextHandler(io.Discard, nil)), nil); err == nil {
			t.Errorf("accepted %q", value)
		}
	}
	for _, bodyDelay := range []bool{false, true} {
		backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if bodyDelay {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(200)
				w.(http.Flusher).Flush()
			}
			select {
			case <-r.Context().Done():
				return
			case <-time.After(100 * time.Millisecond):
			}
			io.WriteString(w, `{"result_code":1,"ret_data":{}}`)
		}))
		for _, tc := range []struct {
			timeout string
			status  int
		}{{"10ms", 200}, {"1s", 200}} {
			h, err := New(Config{BackendTimeout: tc.timeout, Routes: []Route{{Path: "/launcher/GetBaseInfo", Upstream: backend.URL}}}, noSessions{}, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
			if err != nil {
				t.Fatal(err)
			}
			r := httptest.NewRequest("POST", "/launcher/GetBaseInfo", strings.NewReader("res_ver=1"))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if tc.timeout == "10ms" && !strings.Contains(w.Body.String(), `"result_code":6`) {
				t.Errorf("timeout not classified: %s", w.Body.String())
			}
			if w.Code != tc.status {
				t.Errorf("bodyDelay=%v timeout=%s status=%d", bodyDelay, tc.timeout, w.Code)
			}
		}
		backend.Close()
	}
}
