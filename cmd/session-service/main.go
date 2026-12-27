// SPDX-License-Identifier: GPL-3.0-only

// session-service owns shared transport keys behind the private mTLS API.
package main

import (
	"context"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"blustone-transport/internal/app"
	"blustone-transport/internal/secure"
	"blustone-transport/internal/sessionapi"
	"blustone-transport/internal/storage"
)

func main() {
	logger := app.Logger("session-service")
	if len(os.Args) == 2 && app.HasArg("health") {
		if app.Health(app.Env("HEALTH_URL", "https://localhost:8443/readyz"), true) != nil {
			os.Exit(1)
		}
		return
	}
	mode, ok := parseMode(os.Args[1:])
	if !ok {
		logger.Error("invalid_command", "usage", "session-service [serve [--with-workers] | worker]")
		os.Exit(2)
	}
	logger.Info("execution_mode", "api", mode.api, "workers", mode.workers)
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
	// A separate process cannot prune the API's volatile replay map. Refuse
	// this combination before ConfigureReplay can clear durable responses.
	if !durable && !(mode.api && mode.workers) {
		logger.Error("split_mode_requires_durable_replay")
		os.Exit(1)
	}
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
	if origin := os.Getenv("CHAT_QUEUE_ORIGIN"); origin != "" {
		tc, e := secure.Client(os.Getenv("CHAT_QUEUE_CERT"), os.Getenv("CHAT_QUEUE_KEY"), os.Getenv("CHAT_QUEUE_CA"))
		if e != nil || !strings.HasPrefix(origin, "https://") || store.EnableChat(ctx) != nil {
			logger.Error("invalid_chat_queue")
			os.Exit(1)
		}
		client := &http.Client{Transport: &http.Transport{TLSClientConfig: tc}, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		if mode.workers {
			go func() {
				t := time.NewTicker(3 * time.Second)
				defer t.Stop()
				for {
					select {
					case <-ctx.Done():
						return
					case <-t.C:
						if store.PublishChat(ctx, client, strings.TrimSuffix(origin, "/")+"/v1/game-chat-revoke/submit") != nil {
							logger.Warn("chat_revocation_pending")
						}
					}
				}
			}()
		}
	}
	if !mode.api {
		runCleanup(ctx, store, logger, "startup")
		periodicCleanup(ctx, store, logger)
		return
	}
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
	if mode.workers {
		runCleanup(ctx, store, logger, "startup")
		done := make(chan struct{})
		go func() { defer close(done); periodicCleanup(ctx, store, logger) }()
		defer func() { cancel(); <-done }()
	}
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

// One housekeeping task per database. Never overlap cleanup passes.
func periodicCleanup(ctx context.Context, store *storage.SQLite, logger *slog.Logger) {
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
}
