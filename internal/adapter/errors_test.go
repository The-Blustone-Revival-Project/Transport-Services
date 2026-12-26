// SPDX-License-Identifier: GPL-3.0-only

package adapter

import (
	"blustone-transport/internal/protocol"
	"blustone-transport/internal/session"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type testTransport func(*http.Request) (*http.Response, error)

func (f testTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type failureSessions struct {
	noSessions
	key []byte
}

func (s failureSessions) LookupScoped(context.Context, string, string) (session.Context, error) {
	return session.Context{Token: "synthetic", Key: bytes.Clone(s.key)}, nil
}

func TestProtectedBackendFailures(t *testing.T) {
	for _, tc := range []struct {
		name   string
		err    error
		status int
		body   string
		want   int
	}{
		{name: "timeout", err: context.DeadlineExceeded, want: 6},
		{name: "connect", err: &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}, want: 25},
		{name: "dns", err: &net.DNSError{Err: "no such host", Name: "synthetic.invalid"}, want: 25},
		{name: "tls", err: errors.New("TLS trust failure"), want: 14},
		{name: "http_500", status: 500, body: `{"result_code":1,"ret_data":{}}`, want: 14},
		{name: "http_404", status: 404, body: `{}`, want: 14},
		{name: "malformed", status: 200, body: `invalid`, want: 14},
		{name: "missing_code", status: 200, body: `{"ret_data":{}}`, want: 14},
		{name: "business_error", status: 200, body: `{"result_code":4001,"ret_data":null}`, want: 4001},
		{name: "backend_code_5_preserved", status: 200, body: `{"result_code":5,"ret_data":null}`, want: 5},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			transport := testTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				if tc.err != nil {
					return nil, tc.err
				}
				return &http.Response{StatusCode: tc.status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(tc.body)), Request: r}, nil
			})
			key := bytes.Repeat([]byte{7}, 48)
			h, err := New(Config{Routes: []Route{{Path: "/demo", Upstream: "https://backend.example/demo"}}}, failureSessions{key: key}, slog.New(slog.NewTextHandler(io.Discard, nil)), transport)
			if err != nil {
				t.Fatal(err)
			}
			plain := []byte("pvid=1")
			ciphertext, err := protocol.Encrypt(key, plain)
			if err != nil {
				t.Fatal(err)
			}
			r := httptest.NewRequest("POST", "/demo", bytes.NewReader(ciphertext))
			r.Header.Set("Content-Type", "application/octet-stream")
			r.Header.Set("PV-AccessToken", "synthetic")
			r.Header.Set("PV-Signature", protocol.Sign(key, plain))
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != 200 || calls != 1 {
				t.Fatalf("status %d calls %d", w.Code, calls)
			}
			decoded, err := protocol.Open(key, w.Body.Bytes(), w.Header().Get("PV-Signature"))
			if err != nil {
				t.Fatal(err)
			}
			var envelope struct {
				Code int             `json:"result_code"`
				Data json.RawMessage `json:"ret_data"`
			}
			if json.Unmarshal(decoded, &envelope) != nil || envelope.Code != tc.want || string(envelope.Data) != "null" {
				t.Fatal(string(decoded))
			}
		})
	}
}
