// SPDX-License-Identifier: GPL-3.0-only

package adapter

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"io"
	"log"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"

	"blustone-transport/internal/devpki"
	"blustone-transport/internal/protocol"
	"blustone-transport/internal/secure"
)

func TestBackendTLSIdentityAndTrustIsolation(t *testing.T) {
	first, second := t.TempDir(), t.TempDir()
	for _, dir := range []string{first, second} {
		if err := devpki.Generate(dir); err != nil {
			t.Fatal(err)
		}
	}
	settings := func(dir, name string) BackendTLS {
		return BackendTLS{CertFile: filepath.Join(dir, name+".crt"), KeyFile: filepath.Join(dir, name+".key"), CAFile: filepath.Join(dir, "ca.crt")}
	}
	var calls atomic.Int32
	server := func(dir string) *httptest.Server {
		config, err := secure.Server(filepath.Join(dir, "session-service.crt"), filepath.Join(dir, "session-service.key"), filepath.Join(dir, "ca.crt"))
		if err != nil {
			t.Fatal(err)
		}
		s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			binding := r.Header.Get("X-Blustone-Session")
			if r.URL.Path == "/a" || r.URL.Path == "/redirect" {
				if len(binding) != 64 || binding == "synthetic" {
					t.Error("missing private session binding")
				}
			} else if binding != "" {
				t.Error("binding leaked to unconfigured backend")
			}
			if r.URL.Path == "/redirect" {
				http.Redirect(w, r, "https://must-not-follow.invalid", 302)
				return
			}
			identity := "none"
			if len(r.TLS.PeerCertificates) > 0 {
				identity = r.TLS.PeerCertificates[0].URIs[0].String()
			}
			json.NewEncoder(w).Encode(map[string]any{"result_code": 1, "ret_data": identity})
		}))
		// Ask for a certificate, but allow an explicitly CA-only backend too.
		config.ClientAuth = tls.VerifyClientCertIfGiven
		s.TLS = config
		s.Config.ErrorLog = log.New(io.Discard, "", 0)
		s.StartTLS()
		t.Cleanup(s.Close)
		return s
	}
	a, b := server(first), server(second)
	fallbackTLS, err := secure.Client(filepath.Join(first, "healthcheck.crt"), filepath.Join(first, "healthcheck.key"), filepath.Join(first, "ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	fallback := &http.Transport{TLSClientConfig: fallbackTLS}
	defer fallback.CloseIdleConnections()
	config := Config{
		Backends:   map[string]string{"a": a.URL, "b": a.URL, "c": b.URL, "trust": a.URL, "wrong": b.URL},
		BackendTLS: map[string]BackendTLS{"a": settings(first, "adapter-a"), "b": settings(first, "adapter-b"), "c": settings(second, "adapter-a"), "trust": {CAFile: filepath.Join(first, "ca.crt")}, "wrong": settings(first, "adapter-a")},
		Groups:     map[string]Group{"a": {Backend: "a", Paths: []string{"/a", "/override", "/redirect"}}, "b": {Backend: "b", Paths: []string{"/b"}}, "c": {Backend: "c", Paths: []string{"/c"}}, "trust": {Backend: "trust", Paths: []string{"/trust"}}, "wrong": {Backend: "wrong", Paths: []string{"/wrong"}}},
		Routes:     []Route{{Path: "/fallback", Upstream: a.URL + "/fallback"}, {Path: "/override", Upstream: a.URL + "/override"}},
	}
	enabled := config.BackendTLS["a"]
	enabled.SessionBinding = true
	config.BackendTLS["a"] = enabled
	key := bytes.Repeat([]byte{13}, 48)
	h, err := New(config, failureSessions{key: key}, slog.New(slog.NewTextHandler(io.Discard, nil)), fallback)
	if err != nil {
		t.Fatal(err)
	}
	request := func(path string) (int, string) {
		t.Helper()
		r := protectedRequest(t, key)
		r.URL.Path = path
		r.Header.Set("X-Blustone-Session", "spoofed")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		body, err := protocol.Open(key, w.Body.Bytes(), w.Header().Get("PV-Signature"))
		if err != nil {
			t.Fatal(err)
		}
		var envelope struct {
			Code int    `json:"result_code"`
			Data string `json:"ret_data"`
		}
		if json.Unmarshal(body, &envelope) != nil {
			t.Fatal(string(body))
		}
		return envelope.Code, envelope.Data
	}
	for _, tc := range []struct{ path, identity string }{{"/a", "adapter-a"}, {"/b", "adapter-b"}, {"/a", "adapter-a"}, {"/b", "adapter-b"}, {"/c", "adapter-a"}, {"/trust", "none"}, {"/fallback", "healthcheck"}, {"/override", "healthcheck"}} {
		code, identity := request(tc.path)
		want := tc.identity
		if want != "none" {
			want = "spiffe://blustone.local/" + want
		}
		if code != 1 || identity != want {
			t.Fatalf("%s got %d/%s want %s", tc.path, code, identity, want)
		}
	}
	before := calls.Load()
	if code, _ := request("/wrong"); code != 14 || calls.Load() != before {
		t.Fatal("backend trust failure did not fail closed")
	}
	if code, _ := request("/redirect"); code != 14 {
		t.Fatal("redirect followed")
	}
}

func TestBindingIsolation(t *testing.T) {
	key := bytes.Repeat([]byte{1}, 48)
	a := backendBinding(key, "a", "game")
	if a != backendBinding(key, "a", "game") || a == backendBinding(key, "b", "game") ||
		a == backendBinding(key, "a", "other") || a == backendBinding([]byte("other"), "a", "game") {
		t.Fatal("session or backend isolation failed")
	}
}

func TestBackendTLSConfigurationValidation(t *testing.T) {
	for _, tc := range []struct {
		origin   string
		settings BackendTLS
	}{{"http://example.test", BackendTLS{CAFile: "ca"}}, {"https://example.test", BackendTLS{}}, {"https://example.test", BackendTLS{CAFile: "ca", CertFile: "cert"}}, {"https://example.test", BackendTLS{CAFile: "missing"}}, {"https://example.test", BackendTLS{CAFile: "ca", SessionBinding: true}}} {
		if _, err := New(Config{Backends: map[string]string{"x": tc.origin}, BackendTLS: map[string]BackendTLS{"x": tc.settings}}, noSessions{}, slog.New(slog.NewTextHandler(io.Discard, nil)), nil); err == nil {
			t.Fatal("invalid TLS configuration accepted")
		}
	}
	if _, err := New(Config{BackendTLS: map[string]BackendTLS{"missing": {CAFile: "ca"}}}, noSessions{}, slog.New(slog.NewTextHandler(io.Discard, nil)), nil); err == nil {
		t.Fatal("unknown backend accepted")
	}
	c := Config{BackendTLS: map[string]BackendTLS{"x": {CertFile: "client.crt", KeyFile: "client.key", CAFile: "ca.crt"}}}
	c.ResolveFiles(t.TempDir())
	for _, p := range []string{c.BackendTLS["x"].CertFile, c.BackendTLS["x"].KeyFile, c.BackendTLS["x"].CAFile} {
		if !filepath.IsAbs(p) {
			t.Fatal("TLS path not resolved")
		}
	}
}
