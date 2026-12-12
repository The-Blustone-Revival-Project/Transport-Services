// SPDX-License-Identifier: GPL-3.0-only

// adapter hosts public transport; account and gameplay rules live in backends.
package main

import (
	"net/http"
	"os"
	"path/filepath"
	"time"

	"blustone-transport/internal/adapter"
	"blustone-transport/internal/app"
	"blustone-transport/internal/secure"
	"blustone-transport/internal/sessionapi"
)

func main() {
	logger := app.Logger("adapter")
	if app.HasArg("health") {
		if app.Health(app.Env("HEALTH_URL", "http://localhost:8080/readyz"), false) != nil {
			os.Exit(1)
		}
		return
	}
	ctx, cancel := app.Signals()
	defer cancel()
	config := adapter.Config{}
	if app.JSONFile(os.Getenv("ROUTES_FILE"), &config) != nil {
		logger.Error("configuration_error", "code", "invalid_routes")
		os.Exit(1)
	}
	config.ResolveFiles(filepath.Dir(os.Getenv("ROUTES_FILE")))
	privateTLS, err := secure.Client(os.Getenv("MTLS_CERT_FILE"), os.Getenv("MTLS_KEY_FILE"), os.Getenv("MTLS_CA_FILE"))
	if err != nil {
		logger.Error("configuration_error", "code", "invalid_session_tls")
		os.Exit(1)
	}
	sessions, err := sessionapi.NewClient(os.Getenv("SESSION_URL"), privateTLS)
	if err != nil {
		logger.Error("configuration_error", "code", "invalid_session_url")
		os.Exit(1)
	}
	backendTransport := &http.Transport{MaxIdleConnsPerHost: 32, IdleConnTimeout: 30 * time.Second, TLSHandshakeTimeout: 5 * time.Second, TLSClientConfig: secure.Policy()}
	if os.Getenv("BACKEND_MTLS_CERT_FILE") != "" || os.Getenv("BACKEND_MTLS_KEY_FILE") != "" || os.Getenv("BACKEND_CA_FILE") != "" {
		backendTransport.TLSClientConfig, err = secure.Client(os.Getenv("BACKEND_MTLS_CERT_FILE"), os.Getenv("BACKEND_MTLS_KEY_FILE"), os.Getenv("BACKEND_CA_FILE"))
		if err != nil {
			logger.Error("configuration_error", "code", "invalid_backend_tls")
			os.Exit(1)
		}
	}
	handler, err := adapter.New(config, sessions, logger, backendTransport)
	if err != nil {
		logger.Error("configuration_error", "code", "invalid_adapter")
		os.Exit(1)
	}
	publicTLS, err := app.PublicTLS(os.Getenv("PUBLIC_TLS_CERT_FILE"), os.Getenv("PUBLIC_TLS_KEY_FILE"))
	if err != nil {
		logger.Error("configuration_error", "code", "invalid_public_tls")
		os.Exit(1)
	}
	backendTimeout, err := config.Timeout()
	if err != nil {
		logger.Error("configuration_error", "code", "invalid_backend_timeout")
		os.Exit(1)
	}
	server := &http.Server{WriteTimeout: backendTimeout + 30*time.Second, Addr: app.Env("LISTEN_ADDR", ":8080"), Handler: handler, TLSConfig: publicTLS}
	if app.Run(ctx, server, publicTLS != nil, logger) != nil {
		logger.Error("service_failed")
		os.Exit(1)
	}
}
