// SPDX-License-Identifier: GPL-3.0-only
package adapter

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type discoveryUnavailableSession struct{ noSessions }

func (discoveryUnavailableSession) Ping(context.Context) error {
	return errors.New("private-session-error")
}

func TestDiscoveryGETProbe(t *testing.T) {
	for _, fixture := range []struct {
		name, body string
		code, want int
	}{
		{"operational", `{"result_code":1,"ret_data":{"pv_url":"http://api.example","res_ver":0}}`, 200, 200},
		{"maintenance", `{"result_code":1002,"ret_data":{"pv_url":"http://api.example","res_ver":0}}`, 200, 200},
		{"business failure", `{"result_code":2,"ret_data":{}}`, 200, 503},
		{"html", `<html>private-error</html>`, 200, 503},
		{"oversize", strings.Repeat(" ", (1<<20)+1), 200, 503},
		{"missing version", `{"result_code":1,"ret_data":{"pv_url":"http://api.example"}}`, 200, 503},
		{"missing origin", `{"result_code":1,"ret_data":{"res_ver":0}}`, 200, 503},
		{"redirect", `private-error`, 307, 503},
		{"backend failure", `private-error`, 503, 503},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "POST" || r.URL.RawQuery != "" {
					t.Error("probe did not use exact POST contract")
				}
				b, _ := io.ReadAll(r.Body)
				if r.Header.Get("X-Blustone-Discovery-Probe") != "1" {
					t.Error("unmarked synthetic discovery request")
				}
				if string(b) != "app_code=_SR&res_ver=0&lang=en" {
					t.Error("probe used caller metadata")
				}
				if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" || r.Header.Get("PV-AccessToken") != "" {
					t.Error("caller credentials escaped")
				}
				w.WriteHeader(fixture.code)
				_, _ = w.Write([]byte(fixture.body))
			}))
			defer backend.Close()
			h, err := New(Config{Routes: []Route{{Path: "/launcher/GetBaseInfo", Upstream: backend.URL}}}, noSessions{}, slog.New(slog.NewJSONHandler(io.Discard, nil)), nil)
			if err != nil {
				t.Fatal(err)
			}
			r := httptest.NewRequest("GET", "/launcher/GetBaseInfo", nil)
			r.Header.Set("Authorization", "private-caller")
			r.Header.Set("Cookie", "private-cookie")
			r.Header.Set("PV-AccessToken", "private-token")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != fixture.want || w.Header().Get("X-Blustone-Discovery-Origin") != "primary" || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatal(w.Code, w.Header())
			}
			if strings.Contains(w.Body.String(), "private") || strings.Contains(w.Body.String(), "pv_url") {
				t.Fatal("backend details escaped from health mode")
			}
		})
	}
}

func TestDiscoveryProbeNeedsConfiguredRouteAndSession(t *testing.T) {
	for _, config := range []Config{{}, {Routes: []Route{{Path: "/launcher/GetBaseInfo", Upstream: "http://unused.example"}}}} {
		h, err := New(config, discoveryUnavailableSession{}, slog.New(slog.NewJSONHandler(io.Discard, nil)), nil)
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "/launcher/GetBaseInfo", nil))
		if w.Code != 503 {
			t.Fatal(w.Code)
		}
		w = httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "/launcher/GetBaseInfo?app_code=other", nil))
		if w.Code != 400 {
			t.Fatal(w.Code)
		}
	}
}
