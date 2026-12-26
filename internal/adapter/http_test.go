// SPDX-License-Identifier: GPL-3.0-only

package adapter

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"blustone-transport/internal/session"
)

type noSessions struct{}

func (noSessions) Create(context.Context, []byte) (session.Context, error) {
	return session.Context{}, session.ErrNotFound
}
func (noSessions) LookupScoped(context.Context, string, string) (session.Context, error) {
	return session.Context{}, session.ErrNotFound
}
func (noSessions) Renew(context.Context, string, []byte) (session.Context, error) {
	return session.Context{}, session.ErrNotFound
}
func (noSessions) Revoke(context.Context, string) error     { return nil }
func (noSessions) Invalidate(context.Context, string) error { return nil }
func (noSessions) Ping(context.Context) error               { return nil }

func TestExchangeRequiresCommittedContext(t *testing.T) {
	private, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(private.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	h, err := New(Config{}, noSessions{}, slog.New(slog.NewJSONHandler(io.Discard, nil)), nil)
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{"publicKey": {base64.RawURLEncoding.EncodeToString(der)}}.Encode()
	r := httptest.NewRequest("POST", "/shared_secret/Exchange", strings.NewReader(form))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 503 || w.Header().Get("PV-AccessToken") != "" || w.Header().Get("PV-Signature") != "" {
		t.Fatal("published a context before storage succeeded")
	}
}

func TestExplicitPlainRouteAndEnvelopePreservation(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
			t.Error("caller headers forwarded")
		}
		_, _ = w.Write([]byte(`{"result_code":2010,"ret_data":{"reason":"synthetic"}}`))
	}))
	defer backend.Close()
	h, err := New(Config{Routes: []Route{{Path: "/launcher/GetBaseInfo", Upstream: backend.URL, Response: "envelope"}}}, noSessions{}, logger, nil)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest("POST", "/launcher/GetBaseInfo", strings.NewReader("res_ver=100"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Authorization", "secret")
	request.Header.Set("Cookie", "secret")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, request)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"result_code":2010`) {
		t.Fatal("backend result overwritten")
	}
	bad := httptest.NewRequest("POST", "/launcher/GetBaseInfo", strings.NewReader("ciphertext"))
	bad.Header.Set("Content-Type", "application/octet-stream")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, bad)
	if w.Code != 400 {
		t.Fatal("ciphertext passed through plain route")
	}
	unknown := httptest.NewRequest("POST", "/unknown", strings.NewReader(""))
	w = httptest.NewRecorder()
	h.ServeHTTP(w, unknown)
	if w.Code != 404 {
		t.Fatal("unconfigured route dispatched")
	}
	dup := Route{Path: "/shared_secret/Exchange", Upstream: backend.URL, Response: "data"}
	if _, err = New(Config{Routes: []Route{dup}}, noSessions{}, logger, nil); err == nil {
		t.Fatal("exchange route overridden")
	}
}

func TestDataWrappingRedirectAndLimits(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	for _, tc := range []struct {
		name     string
		status   int
		body     string
		response string
		want     int
		contains string
	}{
		{"data", 200, `[1,2]`, "data", 200, `"ret_data":[1,2]`},
		{"bad_json", 200, `bad`, "envelope", 200, `"result_code":14`},
		{"missing_code", 200, `{"ret_data":{}}`, "envelope", 200, `"result_code":14`},
		{"redirect", 302, `{}`, "envelope", 200, `"result_code":14`},
		{"oversized", 200, strings.Repeat("x", 1025), "data", 200, `"result_code":14`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Location", "http://127.0.0.1:1/never-follow")
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer backend.Close()
			h, err := New(Config{MaxResponseBytes: 1024, Routes: []Route{{Path: "/launcher/GetBaseInfo", Upstream: backend.URL, Response: tc.response}}}, noSessions{}, logger, nil)
			if err != nil {
				t.Fatal(err)
			}
			r := httptest.NewRequest("POST", "/launcher/GetBaseInfo", strings.NewReader("message=x"))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tc.want || !strings.Contains(w.Body.String(), tc.contains) {
				t.Fatalf("unexpected response %d", w.Code)
			}
		})
	}
}
