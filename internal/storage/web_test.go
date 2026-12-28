// SPDX-License-Identifier: GPL-3.0-only
package storage

import (
	"blustone-transport/internal/session"
	"bytes"
	"path/filepath"
	"testing"
	"time"
)

func TestWebGrantRotationAndExpiry(t *testing.T) {
	ctx := t.Context()
	db, e := Open(filepath.Join(t.TempDir(), "sessions.db"), make([]byte, 32), time.Hour)
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	db.now = func() time.Time { return now }
	key := bytes.Repeat([]byte{7}, 48)
	login, e := db.Create(ctx, key)
	if e != nil {
		t.Fatal(e)
	}
	grant := session.WebGrant{Alias: session.WebDigest("random-ticket"), Native: login.Token, Lifetime: 7200}
	expires, e := db.Web(ctx, grant)
	if e != nil {
		t.Fatal(e)
	}
	grant.Native = ""
	grant.Lifetime = 0
	grant.Device = session.WebDigest("first")
	if _, e = db.Web(ctx, grant); e == nil {
		t.Fatal("unbound")
	}
	grant.Open = true
	if _, e = db.Web(ctx, grant); e != nil {
		t.Fatal(e)
	}
	other := grant
	other.Device = session.WebDigest("second")
	if _, e = db.Web(ctx, other); e == nil {
		t.Fatal("transferred")
	}
	now = now.Add(30 * time.Minute)
	next, e := db.Renew(ctx, login.Token, key)
	if e != nil {
		t.Fatal(e)
	}
	grant.Open = false
	now = now.Add(59 * time.Minute)
	if end, e := db.Web(ctx, grant); e != nil || end != expires {
		t.Fatal("renewal", e)
	}
	now = now.Add(time.Minute)
	if _, e = db.Web(ctx, grant); e == nil {
		t.Fatal("web access extended game")
	}
	fresh, e := db.Create(ctx, key)
	if e != nil || fresh.Token == next.Token {
		t.Fatal(e)
	}
	if _, e = db.Web(ctx, grant); e == nil {
		t.Fatal("unrelated login")
	}
}
