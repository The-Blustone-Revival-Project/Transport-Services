// SPDX-License-Identifier: GPL-3.0-only
package secure

import (
	"blustone-transport/internal/devpki"
	"crypto/tls"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

func TestHybridMutualTLSAndDowngradeRejection(t *testing.T) {
	dir := t.TempDir()
	if err := devpki.Generate(dir); err != nil {
		t.Fatal(err)
	}
	file := func(name string) string { return filepath.Join(dir, name) }
	serverTLS, err := Server(file("session-service.crt"), file("session-service.key"), file("ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.TLS.VerifiedChains) == 0 {
			t.Error("client identity not authenticated")
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	server.TLS = serverTLS
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	defer server.Close()
	clientTLS, err := Client(file("adapter-a.crt"), file("adapter-a.key"), file("ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name    string
		alter   func(*tls.Config)
		allowed bool
	}{
		{"hybrid", func(*tls.Config) {}, true},
		{"classical_only", func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.CurveP384} }, false},
		{"tls12", func(c *tls.Config) { c.MinVersion = tls.VersionTLS12; c.MaxVersion = tls.VersionTLS12 }, false},
		{"missing_client_identity", func(c *tls.Config) { c.Certificates = nil }, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			config := clientTLS.Clone()
			test.alter(config)
			transport := &http.Transport{TLSClientConfig: config}
			defer transport.CloseIdleConnections()
			response, err := (&http.Client{Transport: transport}).Get(server.URL)
			if !test.allowed {
				if err == nil {
					response.Body.Close()
					t.Fatal("forbidden handshake accepted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()
			if response.StatusCode != 204 || response.TLS.Version != tls.VersionTLS13 || response.TLS.CurveID != tls.SecP384r1MLKEM1024 {
				t.Fatal("hybrid TLS 1.3 not negotiated")
			}
		})
	}
}
