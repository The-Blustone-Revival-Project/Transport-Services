// SPDX-License-Identifier: GPL-3.0-only

package storage

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"blustone-transport/internal/session"
)

func TestPersistenceEncryptionRevocationExpiry(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "sessions.db")
	master := bytes.Repeat([]byte{0x83}, 32)
	key := bytes.Repeat([]byte{0xf1}, 48)
	s, err := Open(path, master, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	created, err := s.Create(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	if len(created.Token) != 43 || created.Generation != 1 {
		t.Fatal("bad context metadata")
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, key) || bytes.Contains(data, []byte(created.Token)) {
		t.Fatal("plaintext key or token on disk")
	}
	if wrong, err := Open(path, make([]byte, 32), time.Hour); err == nil {
		wrong.Close()
		t.Fatal("accepted wrong master key")
	}
	s, err = Open(path, master, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	got, err := s.Lookup(ctx, created.Token)
	if err != nil || !bytes.Equal(got.Key, key) {
		t.Fatal("restart lost context")
	}
	if err = s.Revoke(ctx, created.Token); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Lookup(ctx, created.Token); !errors.Is(err, session.ErrNotFound) {
		t.Fatal("revoked context accepted")
	}
	fresh, err := s.Create(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	s.now = func() time.Time { return fresh.ExpiresAt }
	if _, err = s.Lookup(ctx, fresh.Token); !errors.Is(err, session.ErrNotFound) {
		t.Fatal("expired context accepted")
	}
	if err = s.Purge(ctx); err != nil {
		t.Fatal(err)
	}
	var count int
	if err = s.db.QueryRow("SELECT COUNT(*) FROM sessions").Scan(&count); err != nil || count != 0 {
		t.Fatal("expiry cleanup failed")
	}
}
