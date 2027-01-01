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
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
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

func TestDiscoveryProbeCache(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const path = "/launcher/GetBaseInfo"
		const body = `{"result_code":1,"ret_data":{"pv_url":"http://api.example","res_ver":0}}`
		var probes, players atomic.Int32
		started, release := make(chan struct{}), make(chan struct{})
		rt := testTransport(func(r *http.Request) (*http.Response, error) {
			if r.Header.Get("X-Blustone-Discovery-Probe") == "1" {
				switch probes.Add(1) {
				case 1:
					close(started)
					<-release
				case 2:
					return nil, errors.New("offline")
				}
			} else {
				players.Add(1)
			}
			return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
		})
		h, err := New(Config{Routes: []Route{{Path: path, Upstream: "http://example.test"}}}, noSessions{}, slog.Default(), rt)
		if err != nil {
			t.Fatal(err)
		}
		get := func() int {
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
			return w.Code
		}
		results := make(chan int, 32)
		for range cap(results) {
			go func() { results <- get() }()
		}
		<-started
		for range 2 {
			r := httptest.NewRequest("POST", path, strings.NewReader("res_ver=7"))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != 200 || w.Body.String() != body {
				t.Errorf("player POST: %d %s", w.Code, w.Body.String())
			}
		}
		close(release)
		for range cap(results) {
			if code := <-results; code != 200 {
				t.Errorf("probe: %d", code)
			}
		}
		if players.Load() != 2 || probes.Load() != 1 {
			t.Fatalf("players=%d probes=%d", players.Load(), probes.Load())
		}
		time.Sleep(30*time.Second - time.Nanosecond)
		if get() != 200 || probes.Load() != 1 {
			t.Fatal("early refresh")
		}
		time.Sleep(time.Nanosecond)
		if get() != 503 || get() != 503 || probes.Load() != 2 {
			t.Fatal("failure not shared at expiry")
		}
		time.Sleep(30*time.Second - time.Nanosecond)
		if get() != 503 || probes.Load() != 2 {
			t.Fatal("early retry after failure")
		}
		time.Sleep(time.Nanosecond)
		if get() != 200 || probes.Load() != 3 {
			t.Fatal("recovery missed")
		}
	})
}
