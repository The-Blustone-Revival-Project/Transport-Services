// SPDX-License-Identifier: GPL-3.0-only

package adapter

import (
	"blustone-transport/internal/protocol"
	"blustone-transport/internal/storage"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestGuardCachesBusinessFailureAndRecoversUncertainOutcome(t *testing.T) {
	for _, tc := range []struct {
		name, body   string
		status, want int
	}{
		{"business-rejection", `{"result_code":2001,"ret_data":{"reason":"missing source"}}`, 200, 2001},
		{"bad-json", `not json`, 200, 3},
		{"bad-envelope", `{"unexpected":true}`, 200, 3},
		{"http-failure", `error`, 503, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store, err := storage.Open(filepath.Join(t.TempDir(), "sessions.db"), bytes.Repeat([]byte{54}, 32), time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			key := bytes.Repeat([]byte{55}, 48)
			c, err := store.Create(context.Background(), key)
			if err != nil {
				t.Fatal(err)
			}
			var calls atomic.Int32
			transport := testTransport(func(*http.Request) (*http.Response, error) {
				calls.Add(1)
				return &http.Response{StatusCode: tc.status, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
			})
			guard := true
			h, err := New(Config{Routes: []Route{{Path: "/gym/LevelUp", Upstream: "http://synthetic.invalid", ReplayGuard: &guard}}}, store, slog.New(slog.NewTextHandler(io.Discard, nil)), transport)
			if err != nil {
				t.Fatal(err)
			}
			for i := 0; i < 2; i++ {
				plain := []byte("pvid=1001&source_inst_list=%5B555%5D")
				cipher, err := protocol.Encrypt(key, plain)
				if err != nil {
					t.Fatal(err)
				}
				r := httptest.NewRequest("POST", "/gym/LevelUp", bytes.NewReader(cipher))
				r.Header.Set("Content-Type", "application/octet-stream")
				r.Header.Set("PV-AccessToken", c.Token)
				r.Header.Set("PV-Signature", protocol.Sign(key, plain))
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				if w.Code != 200 {
					t.Fatal(w.Code)
				}
				body, err := protocol.Open(key, w.Body.Bytes(), w.Header().Get("PV-Signature"))
				if err != nil {
					t.Fatal("response not authenticated", err)
				}
				var envelope struct {
					Code int `json:"result_code"`
				}
				if json.Unmarshal(body, &envelope) != nil || envelope.Code != tc.want {
					t.Fatalf("unexpected cached/recovery response: %s", body)
				}
			}
			if calls.Load() != 1 {
				t.Fatal("duplicate dispatched", calls.Load())
			}
		})
	}
}

func TestReplayGuardIsExplicitAndRequiresProtection(t *testing.T) {
	guard, plain := true, false
	if _, err := compileRoutes(Config{Routes: []Route{{Path: "/launcher/GetBaseInfo", Upstream: "http://synthetic.invalid", Protected: &plain, ReplayGuard: &guard}}}); err == nil {
		t.Fatal("plain replay guard accepted")
	}
	routes, err := compileRoutes(Config{Routes: []Route{{Path: "/gym/LevelUp", Upstream: "http://synthetic.invalid"}}})
	if err != nil || routes["/gym/LevelUp"].ReplayGuard {
		t.Fatal("guard enabled implicitly")
	}
}

func TestReplayIdentityScopesAndUnguardedRequests(t *testing.T) {
	store, err := storage.Open(filepath.Join(t.TempDir(), "sessions.db"), bytes.Repeat([]byte{56}, 32), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	key := bytes.Repeat([]byte{57}, 48)
	a, err := store.Create(context.Background(), key)
	if err != nil {
		t.Fatal(err)
	}
	b, err := store.Create(context.Background(), key)
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	transport := testTransport(func(*http.Request) (*http.Response, error) {
		calls.Add(1)
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"result_code":1,"ret_data":{}}`))}, nil
	})
	guard := true
	h, err := New(Config{Routes: []Route{{Path: "/guard-a", Upstream: "http://synthetic.invalid", ReplayGuard: &guard}, {Path: "/guard-b", Upstream: "http://synthetic.invalid", ReplayGuard: &guard}, {Path: "/unguarded", Upstream: "http://synthetic.invalid"}}}, store, slog.New(slog.NewTextHandler(io.Discard, nil)), transport)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		token, path, form string
		want              int32
	}{
		{a.Token, "/guard-a", "source=555", 1},
		{a.Token, "/guard-a", "source=555", 1},
		{a.Token, "/guard-b", "source=555", 2},
		{a.Token, "/guard-a", "source=556", 3},
		{b.Token, "/guard-a", "source=555", 4},
		{a.Token, "/unguarded", "source=555", 5},
		{a.Token, "/unguarded", "source=555", 6},
	} {
		cipher, err := protocol.Encrypt(key, []byte(tc.form))
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest("POST", tc.path, bytes.NewReader(cipher))
		r.Header.Set("Content-Type", "application/octet-stream")
		r.Header.Set("PV-AccessToken", tc.token)
		r.Header.Set("PV-Signature", protocol.Sign(key, []byte(tc.form)))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 200 || calls.Load() != tc.want {
			t.Fatalf("identity scope/default mismatch for %s: %d calls", tc.path, calls.Load())
		}
		if _, err = protocol.Open(key, w.Body.Bytes(), w.Header().Get("PV-Signature")); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		upstream, scope string
		want            int32
	}{
		{"http://another-world.invalid", "", 7},
		{"http://synthetic.invalid", "shared-world", 8},
		{"http://another-node.invalid", "shared-world", 8},
		{"http://another-node.invalid", "different-world", 9},
	} {
		scoped, err := New(Config{Routes: []Route{{Path: "/guard-a", Upstream: tc.upstream, ReplayGuard: &guard, ReplayScope: tc.scope}}}, store, slog.New(slog.NewTextHandler(io.Discard, nil)), transport)
		if err != nil {
			t.Fatal(err)
		}
		plain := []byte("source=555")
		cipher, err := protocol.Encrypt(key, plain)
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest("POST", "/guard-a", bytes.NewReader(cipher))
		r.Header.Set("Content-Type", "application/octet-stream")
		r.Header.Set("PV-AccessToken", a.Token)
		r.Header.Set("PV-Signature", protocol.Sign(key, plain))
		w := httptest.NewRecorder()
		scoped.ServeHTTP(w, r)
		if w.Code != 200 || calls.Load() != tc.want {
			t.Fatalf("destination scope mismatch: %d calls, want %d", calls.Load(), tc.want)
		}
	}
}
