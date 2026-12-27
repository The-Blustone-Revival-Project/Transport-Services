// SPDX-License-Identifier: GPL-3.0-only
package storage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"
)

func TestChatInspection(t *testing.T) {
	s, e := Open(filepath.Join(t.TempDir(), "test.db"), make([]byte, 32), time.Hour)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	ctx := context.Background()
	if e = s.EnableChat(ctx); e != nil {
		t.Fatal(e)
	}
	v, e := s.Create(ctx, bytes.Repeat([]byte{3}, 48))
	if e != nil {
		t.Fatal(e)
	}
	s.now = func() time.Time { return v.CreatedAt.Add(time.Minute) }
	key, family, until, e := s.Inspect(ctx, v.Token)
	if e != nil || len(family) != sha256.Size || !bytes.Equal(key, v.Key) || !v.ExpiresAt.Equal(until) {
		t.Fatal("inspection renewed or failed", e)
	}
	if e = s.Invalidate(ctx, v.Token); e != nil {
		t.Fatal(e)
	}
	if _, _, _, e = s.Inspect(ctx, tokenHash(v.Token)); e == nil {
		t.Fatal("recovery only")
	}
	called := false
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var x struct{ Payload map[string]string }
		if json.NewDecoder(r.Body).Decode(&x) != nil || x.Payload["type"] != "chat.revoke.v1" || x.Payload["id"] == tokenHash(v.Token) {
			t.Error("invalid revocation")
		}
		called = true
	}))
	defer api.Close()
	if e = s.PublishChat(ctx, api.Client(), api.URL); e != nil || !called {
		t.Fatal(e)
	}
}
