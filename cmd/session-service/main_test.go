// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"blustone-transport/internal/storage"
	"bytes"
	"context"
	"encoding/base64"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCleanupDiagnosticsContainOnlyCounts(t *testing.T) {
	store, err := storage.Open(filepath.Join(t.TempDir(), "sessions.db"), bytes.Repeat([]byte{31}, 32), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	key := bytes.Repeat([]byte{32}, 48)
	created, err := store.Create(context.Background(), key)
	if err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))
	runCleanup(context.Background(), store, logger, "startup")
	text := logs.String()
	for _, field := range []string{`"msg":"session_cleanup"`, `"trigger":"startup"`, `"deleted_sessions":0`, `"duration_ms":`, `"sessions":1`, `"database_bytes":`, `"wal_bytes":`} {
		if !strings.Contains(text, field) {
			t.Error("missing diagnostic", field)
		}
	}
	for _, secret := range []string{created.Token, base64.StdEncoding.EncodeToString(key), "sessions.db"} {
		if strings.Contains(text, secret) {
			t.Fatal("sensitive data logged")
		}
	}
	logs.Reset()
	runCleanup(context.Background(), store, logger, "periodic")
	if !strings.Contains(logs.String(), `"trigger":"periodic"`) || !strings.Contains(logs.String(), `"msg":"session_storage_stats"`) {
		t.Fatal("periodic diagnostics missing")
	}
	logs.Reset()
	store.Close()
	runCleanup(context.Background(), store, logger, "periodic")
	if !strings.Contains(logs.String(), "session_cleanup_failed") || strings.Contains(logs.String(), "session_storage_stats") {
		t.Fatal("failed cleanup misreported")
	}
}
