// SPDX-License-Identifier: GPL-3.0-only

package storage

import (
	"blustone-transport/internal/session"
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestSlidingExpiryPersistsAndDoesNotExpireActivePlay(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "sessions.db")
	master := bytes.Repeat([]byte{4}, 32)
	key := bytes.Repeat([]byte{5}, 48)
	s, err := Open(path, master, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return now }
	original, err := s.Create(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	var latest session.Context
	// Continue well beyond the original one-hour expiry, including across days.
	for i := 0; i < 100; i++ {
		now = now.Add(30 * time.Minute)
		latest, err = s.Lookup(ctx, original.Token)
		if err != nil {
			t.Fatal("active session expired", err)
		}
		if !latest.ExpiresAt.Equal(now.Add(time.Hour)) || latest.Token != original.Token || !bytes.Equal(latest.Key, key) || latest.CreatedAt != original.CreatedAt || latest.Generation != original.Generation {
			t.Fatal("lookup changed identity or failed to renew")
		}
	}
	s.Close()
	s, err = Open(path, master, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.now = func() time.Time { return now }
	// Backward clock movement must not shorten the persisted expiry.
	now = now.Add(-10 * time.Minute)
	got, err := s.Lookup(ctx, original.Token)
	if err != nil || got.ExpiresAt != latest.ExpiresAt {
		t.Fatal("renewed expiry not persisted or was shortened")
	}
	now = latest.ExpiresAt
	if _, err = s.Lookup(ctx, original.Token); !errors.Is(err, session.ErrNotFound) {
		t.Fatal("expired session resurrected")
	}
	if err = s.Purge(ctx); err != nil {
		t.Fatal(err)
	}
	var count int
	s.db.QueryRow("SELECT COUNT(*) FROM sessions").Scan(&count)
	if count != 0 {
		t.Fatal("expired context not purged")
	}
}

func TestConcurrentRenewalAndRevocation(t *testing.T) {
	ctx := context.Background()
	s, err := Open(filepath.Join(t.TempDir(), "sessions.db"), bytes.Repeat([]byte{6}, 32), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	start := time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return start }
	created, err := s.Create(ctx, bytes.Repeat([]byte{7}, 48))
	if err != nil {
		t.Fatal(err)
	}
	now := start.Add(45 * time.Minute)
	s.now = func() time.Time { return now }
	var wg sync.WaitGroup
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, err := s.Lookup(ctx, created.Token)
			if err != nil || got.ExpiresAt != now.Add(time.Hour) {
				t.Error("concurrent renewal failed", err)
			}
		}()
	}
	wg.Wait()
	if err = s.Revoke(ctx, created.Token); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Minute)
	if _, err = s.Lookup(ctx, created.Token); !errors.Is(err, session.ErrNotFound) {
		t.Fatal("revoked session renewed")
	}
	var expiry int64
	if err = s.db.QueryRow("SELECT expires_at FROM sessions WHERE token_hash=?", tokenHash(created.Token)).Scan(&expiry); err != nil || expiry != start.Add(105*time.Minute).Unix() {
		t.Fatal("failed lookup altered expiry")
	}
}

func TestCorruptSessionDoesNotRenew(t *testing.T) {
	ctx := context.Background()
	s, err := Open(filepath.Join(t.TempDir(), "sessions.db"), bytes.Repeat([]byte{8}, 32), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	now := time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return now }
	created, err := s.Create(ctx, bytes.Repeat([]byte{9}, 48))
	if err != nil {
		t.Fatal(err)
	}
	s.db.Exec("UPDATE sessions SET key_cipher=? WHERE token_hash=?", []byte("corrupted"), tokenHash(created.Token))
	now = now.Add(30 * time.Minute)
	if _, err = s.Lookup(ctx, created.Token); err == nil {
		t.Fatal("corrupt context accepted")
	}
	var expiry int64
	s.db.QueryRow("SELECT expires_at FROM sessions WHERE token_hash=?", tokenHash(created.Token)).Scan(&expiry)
	if expiry != created.ExpiresAt.Unix() {
		t.Fatal("corrupt context renewed")
	}
}
