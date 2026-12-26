// SPDX-License-Identifier: GPL-3.0-only

package adapter

import (
	"blustone-transport/internal/secure"
	"errors"
	"net/http"
	"strings"
	"time"
)

func backendClients(config Config, fallback http.RoundTripper, timeout time.Duration) (map[string]*http.Client, error) {
	clients := make(map[string]*http.Client, len(config.BackendTLS))
	for name, settings := range config.BackendTLS {
		origin, ok := config.Backends[name]
		if !ok || !strings.HasPrefix(origin, "https://") {
			return nil, errors.New("backend_tls requires a named HTTPS backend")
		}
		if settings.CAFile == "" || (settings.CertFile == "") != (settings.KeyFile == "") {
			return nil, errors.New("backend_tls requires a CA file and a complete optional certificate/key pair")
		}
		if settings.PlatformLogin && (settings.CertFile == "" || settings.SessionBinding) {
			return nil, errors.New("platform_login requires a dedicated mTLS identity without legacy binding")
		}
		if settings.SessionBinding && settings.CertFile == "" {
			return nil, errors.New("session_binding requires a dedicated mTLS client identity")
		}
		base, ok := fallback.(*http.Transport)
		if !ok {
			return nil, errors.New("backend_tls requires a cloneable HTTP transport")
		}
		tlsConfig, err := secure.TrustClient(settings.CAFile)
		if settings.CertFile != "" {
			tlsConfig, err = secure.Client(settings.CertFile, settings.KeyFile, settings.CAFile)
		}
		if err != nil {
			return nil, errors.New("cannot load backend TLS configuration")
		}
		transport := base.Clone()
		// Replace, never merge: another backend's identity/trust must not leak here.
		transport.TLSClientConfig = tlsConfig
		clients[name] = &http.Client{Transport: transport, Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	return clients, nil
}
