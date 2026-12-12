// SPDX-License-Identifier: GPL-3.0-only

package storage

import (
	"bytes"
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestHousekeepingCountsAndSizes(t *testing.T) {
	ctx := context.Background()
	s, err := Open(filepath.Join(t.TempDir(), "sessions.db"), bytes.Repeat([]byte{21}, 32), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	now := time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return now }
	old, err := s.Create(ctx, bytes.Repeat([]byte{22}, 48))
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(30 * time.Minute)
	active, err := s.Create(ctx, bytes.Repeat([]byte{23}, 48))
	if err != nil {
		t.Fatal(err)
	}
	revoked, err := s.Create(ctx, bytes.Repeat([]byte{24}, 48))
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Revoke(ctx, revoked.Token); err != nil {
		t.Fatal(err)
	}
	now = old.ExpiresAt
	deleted, err := s.PurgeExpired(ctx)
	if err != nil || deleted != 1 {
		t.Fatal("wrong purge result", deleted, err)
	}
	stats, err := s.Stats(ctx)
	if err != nil || stats.Sessions != 2 || stats.DatabaseBytes <= 0 || stats.WALBytes < 0 {
		t.Fatal("wrong storage stats", stats, err)
	}
	if _, err = s.Lookup(ctx, active.Token); err != nil {
		t.Fatal("active record removed")
	}
	if deleted, err = s.PurgeExpired(ctx); err != nil || deleted != 0 {
		t.Fatal("repeated purge not empty", deleted, err)
	}
	s.Close()
	if _, err = s.PurgeExpired(ctx); err == nil {
		t.Fatal("closed store cleanup reported success")
	}
	if _, err = s.Stats(ctx); err == nil {
		t.Fatal("closed store stats reported success")
	}
}
