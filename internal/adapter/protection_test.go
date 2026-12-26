// SPDX-License-Identifier: GPL-3.0-only

package adapter

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"blustone-transport/internal/protocol"
	"blustone-transport/internal/session"
)

func protectedRequest(t *testing.T, key []byte) *http.Request {
	t.Helper()
	plain := []byte("pvid=1")
	body, err := protocol.Encrypt(key, plain)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("POST", "/demo", bytes.NewReader(body))
	r.Header.Set("Content-Type", "application/octet-stream")
	r.Header.Set("PV-AccessToken", "synthetic")
	r.Header.Set("PV-Signature", protocol.Sign(key, plain))
	return r
}

func TestResponseShapeNeverDisablesProtection(t *testing.T) {
	const secret = "synthetic-private-backend-data"
	for _, mode := range []string{"data", "envelope"} {
		t.Run(mode, func(t *testing.T) {
			key := bytes.Repeat([]byte{9}, 48)
			backendBody := `{"message":"` + secret + `"}`
			if mode == "envelope" {
				backendBody = `{"result_code":1,"ret_data":` + backendBody + `}`
			}
			transport := testTransport(func(r *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(backendBody)), Request: r}, nil
			})
			h, err := New(Config{Routes: []Route{{Path: "/demo", Upstream: "https://example.test/demo", Response: mode}}}, failureSessions{key: key}, slog.New(slog.NewTextHandler(io.Discard, nil)), transport)
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, protectedRequest(t, key))
			if w.Code != 200 || w.Header().Get("Content-Type") != "application/octet-stream" || bytes.Contains(w.Body.Bytes(), []byte(secret)) {
				t.Fatal("backend data not protected")
			}
			decoded, err := protocol.Open(key, w.Body.Bytes(), w.Header().Get("PV-Signature"))
			if err != nil {
				t.Fatal(err)
			}
			var envelope struct {
				Code int `json:"result_code"`
				Data struct {
					Message string `json:"message"`
				} `json:"ret_data"`
			}
			if json.Unmarshal(decoded, &envelope) != nil || envelope.Code != 1 || envelope.Data.Message != secret {
				t.Fatal("decoded response differs")
			}
		})
	}
}

func TestProtectionFailureNeverFallsBackToBackendPlaintext(t *testing.T) {
	const secret = "synthetic-private-backend-data"
	h := &Handler{}
	for _, encoding := range []string{"", "x-pv2-secure-v1", "x-pv2-secure-v2"} {
		r := httptest.NewRequest("POST", "/demo", nil)
		r.Header.Set("Accept-Encoding", encoding)
		w := httptest.NewRecorder()
		// An invalid context injects a protection failure after backend data exists.
		h.respond(w, r, session.Context{Key: []byte("invalid")}, true, 200, []byte(`{"result_code":1,"ret_data":"`+secret+`"}`))
		if w.Code != 500 || bytes.Contains(w.Body.Bytes(), []byte(secret)) || w.Header().Get("PV-Signature") != "" || w.Header().Get("PV-AccessToken") != "" {
			t.Fatal("protection failure disclosed backend data or credentials")
		}
		var envelope struct {
			Code int `json:"result_code"`
			Data any `json:"ret_data"`
		}
		if json.Unmarshal(w.Body.Bytes(), &envelope) != nil || envelope.Code != 14 || envelope.Data != nil {
			t.Fatal("expected generic failure only")
		}
	}
}

type outageSessions struct {
	noSessions
	key  []byte
	down atomic.Bool
}

func (s *outageSessions) LookupScoped(context.Context, string, string) (session.Context, error) {
	if s.down.Load() {
		return session.Context{}, errors.New("synthetic unavailable store")
	}
	return session.Context{Token: "synthetic", Key: bytes.Clone(s.key)}, nil
}
func (s *outageSessions) Ping(context.Context) error {
	if s.down.Load() {
		return errors.New("synthetic unavailable store")
	}
	return nil
}

func TestSessionOutageAllowsAuthorizedWorkButBlocksNewDispatch(t *testing.T) {
	key := bytes.Repeat([]byte{11}, 48)
	store := &outageSessions{key: key}
	calls := 0
	transport := testTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		store.down.Store(true)
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"result_code":1,"ret_data":{"message":"synthetic-private-data"}}`)), Request: r}, nil
	})
	h, err := New(Config{Routes: []Route{{Path: "/demo", Upstream: "https://example.test/demo"}}}, store, slog.New(slog.NewTextHandler(io.Discard, nil)), transport)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, protectedRequest(t, key))
	decoded, err := protocol.Open(key, w.Body.Bytes(), w.Header().Get("PV-Signature"))
	if err != nil || w.Code != 200 || !bytes.Contains(decoded, []byte("synthetic-private-data")) {
		t.Fatal("authorized in-flight work failed")
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, protectedRequest(t, key))
	if w.Code != 503 || calls != 1 || strings.Contains(w.Body.String(), "synthetic-private-data") || w.Header().Get("PV-Signature") != "" {
		t.Fatal("session outage did not fail closed")
	}
	for _, tc := range []struct {
		path   string
		status int
	}{{"/healthz", 200}, {"/readyz", 503}} {
		w = httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", tc.path, nil))
		if w.Code != tc.status {
			t.Fatal(tc.path, w.Code)
		}
	}
	store.down.Store(false)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, protectedRequest(t, key))
	if w.Code != 200 || calls != 2 {
		t.Fatal("adapter did not recover")
	}
}
