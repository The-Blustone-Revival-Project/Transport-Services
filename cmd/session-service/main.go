// SPDX-License-Identifier: GPL-3.0-only

// session-service owns shared transport keys behind the private mTLS API.
package main

import (
	"context"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"time"

	"blustone-transport/internal/app"
	"blustone-transport/internal/secure"
	"blustone-transport/internal/sessionapi"
	"blustone-transport/internal/storage"
)

func main() {
	logger := app.Logger("session-service")
	if app.HasArg("health") {
		if app.Health(app.Env("HEALTH_URL", "https://localhost:8443/readyz"), true) != nil {
			os.Exit(1)
		}
		return
	}
	ctx, cancel := app.Signals()
	defer cancel()
	ttl, err := app.Duration("SESSION_TTL", 24*time.Hour)
	if err != nil {
		logger.Error("configuration_error", "code", "invalid_ttl")
		os.Exit(1)
	}
	master, err := os.ReadFile(os.Getenv("STORAGE_KEY_FILE"))
	if err != nil || len(master) != 32 {
		logger.Error("configuration_error", "code", "invalid_storage_key")
		os.Exit(1)
	}
	store, err := storage.Open(app.Env("SQLITE_PATH", "/data/sessions.db"), master, ttl)
	clear(master)
	if err != nil {
		logger.Error("storage_open_failed")
		os.Exit(1)
	}
	defer store.Close()
	durable, parseErr := strconv.ParseBool(app.Env("REPLAY_CACHE_DURABLE", "true"))
	cacheTTL, ttlErr := app.Duration("REPLAY_CACHE_TTL", 15*time.Minute)
	maxBytes, sizeErr := strconv.ParseInt(app.Env("REPLAY_CACHE_MAX_BYTES", "67108864"), 10, 64)
	if parseErr != nil || ttlErr != nil || sizeErr != nil || store.ConfigureReplay(durable, cacheTTL, maxBytes) != nil {
		logger.Error("configuration_error", "code", "invalid_replay_cache")
		os.Exit(1)
	}
	enabled, rateBoolErr := strconv.ParseBool(app.Env("RATE_LIMIT_ENABLED", "false"))
	requests, rateCountErr := strconv.Atoi(app.Env("RATE_LIMIT_REQUESTS", "100"))
	window, rateWindowErr := app.Duration("RATE_LIMIT_WINDOW", time.Minute)
	code, rateCodeErr := strconv.Atoi(app.Env("RATE_LIMIT_RESULT_CODE", "26"))
	if rateBoolErr != nil || rateCountErr != nil || rateWindowErr != nil || rateCodeErr != nil || store.ConfigureRate(enabled, requests, window, code) != nil {
		logger.Error("configuration_error", "code", "invalid_rate_limit")
		os.Exit(1)
	}
	logger.Info("transport_policy", "rate_limit_enabled", enabled, "rate_limit_requests", requests, "rate_window_ms", window.Milliseconds(), "rate_limit_result_code", code, "replay_cache_durable", durable, "replay_cache_ttl_ms", cacheTTL.Milliseconds(), "replay_cache_max_bytes", maxBytes)
	tlsConfig, err := secure.Server(os.Getenv("MTLS_CERT_FILE"), os.Getenv("MTLS_KEY_FILE"), os.Getenv("MTLS_CA_FILE"))
	if err != nil {
		logger.Error("configuration_error", "code", "invalid_tls")
		os.Exit(1)
	}
	policy := sessionapi.FilePolicy(os.Getenv("IDENTITIES_FILE"))
	if p, e := policy(); e != nil || len(p) == 0 {
		logger.Error("configuration_error", "code", "invalid_identities")
		os.Exit(1)
	}
	// Delete stale sessions before listening, then run bounded hourly housekeeping.
	runCleanup(ctx, store, logger, "startup")
	go func() {
		ticker := time.NewTicker(time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				runCleanup(ctx, store, logger, "periodic")
			}
		}
	}()
	server := &http.Server{Addr: app.Env("LISTEN_ADDR", ":8443"), Handler: sessionapi.Handler(store, policy, logger), TLSConfig: tlsConfig}
	if app.Run(ctx, server, true, logger) != nil {
		logger.Error("service_failed")
		os.Exit(1)
	}
}

func runCleanup(parent context.Context, store *storage.SQLite, logger *slog.Logger, trigger string) {
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	started := time.Now()
	deleted, err := store.PurgeExpired(ctx)
	duration := time.Since(started).Milliseconds()
	if err != nil {
		if parent.Err() == nil {
			logger.Warn("session_cleanup_failed", "trigger", trigger, "duration_ms", duration)
		}
		return
	}
	logger.Info("session_cleanup", "trigger", trigger, "deleted_sessions", deleted, "duration_ms", duration)
	stats, err := store.Stats(ctx)
	if err != nil {
		if parent.Err() == nil {
			logger.Warn("session_storage_stats_failed", "trigger", trigger)
		}
		return
	}
	logger.Info("session_storage_stats", "trigger", trigger, "sessions", stats.Sessions, "database_bytes", stats.DatabaseBytes, "wal_bytes", stats.WALBytes)
}
