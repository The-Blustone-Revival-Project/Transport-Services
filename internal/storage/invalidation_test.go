// SPDX-License-Identifier: GPL-3.0-only

package storage

import (
	"blustone-transport/internal/session"
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestInvalidationPersistsWithoutRenewingOrResurrecting(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "sessions.db")
	master := bytes.Repeat([]byte{31}, 32)
	s, err := Open(path, master, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	s.now = func() time.Time { return now }
	c, err := s.Create(ctx, bytes.Repeat([]byte{32}, 48))
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Invalidate(ctx, c.Token); err != nil {
		t.Fatal(err)
	}
	if err = s.Invalidate(ctx, c.Token); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s, err = Open(path, master, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	now = now.Add(30 * time.Minute)
	s.now = func() time.Time { return now }
	recovery, err := s.Lookup(ctx, c.Token)
	if err != nil || !recovery.RecoveryRequired || !recovery.ExpiresAt.Equal(c.ExpiresAt) || !bytes.Equal(c.Key, recovery.Key) {
		t.Fatal("recovery state/key/deadline not preserved", err)
	}
	if err = s.Revoke(ctx, c.Token); err != nil {
		t.Fatal(err)
	}
	if err = s.Invalidate(ctx, c.Token); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Lookup(ctx, c.Token); !errors.Is(err, session.ErrNotFound) {
		t.Fatal("hard revocation resurrected")
	}
	expired, err := s.Create(ctx, c.Key)
	if err != nil {
		t.Fatal(err)
	}
	now = expired.ExpiresAt
	if err = s.Invalidate(ctx, expired.Token); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Lookup(ctx, expired.Token); !errors.Is(err, session.ErrNotFound) {
		t.Fatal("expired context resurrected")
	}
}
