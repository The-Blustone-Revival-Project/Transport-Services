// SPDX-License-Identifier: GPL-3.0-only
package storage

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"blustone-transport/internal/session"
)

func TestScopedSessionRestartAndRotation(t *testing.T) {
	// Matched by PV's TestLoginBoundEquipmentProof.
	secret := make([]byte, 32)
	for i := range secret {
		secret[i] = byte(i + 1)
	}
	if session.Binding(secret, "world:4") != "23297f4c76ea2a56866334d05a7643ac17aeff95543e4adcae14be03dfc151dd" {
		t.Fatal("world alias drift")
	}
	for _, scope := range []string{"world:04", "world:-1", "world:0", "world:2147483648", "4", "world:", "other"} {
		if session.ValidScope(scope) {
			t.Fatal("invalid scope", scope)
		}
	}
	db := filepath.Join(t.TempDir(), "sessions.db")
	ctx := t.Context()
	open := func() *SQLite {
		store, e := Open(db, secret, time.Hour)
		if e != nil {
			t.Fatal(e)
		}
		return store
	}
	s := open()
	first, e := s.Create(ctx, bytes.Repeat([]byte{2}, 48))
	if e != nil {
		t.Fatal(e)
	}
	get := func(token string) string {
		c, e := s.LookupScoped(ctx, token, "world:4")
		if e != nil || len(c.Binding) != 64 || len(c.Key) != 48 {
			t.Fatal("scoped lookup", e)
		}
		return c.Binding
	}
	alias := get(first.Token)
	s.Close()
	s = open()
	defer s.Close()
	if get(first.Token) != alias {
		t.Fatal("restart lost alias")
	}
	next, e := s.Renew(ctx, first.Token, bytes.Repeat([]byte{3}, 48))
	if e != nil || get(next.Token) != alias {
		t.Fatal("failed continuity", e)
	}
	if _, e = s.Renew(ctx, first.Token, first.Key); e == nil {
		t.Fatal("forked successor")
	}
	if e = s.Invalidate(ctx, next.Token); e != nil {
		t.Fatal(e)
	}
	if _, e = s.Renew(ctx, next.Token, first.Key); e == nil {
		t.Fatal("recovery-only renewed")
	}
	if c, e := s.LookupScoped(ctx, next.Token, "platform"); e != nil || !c.RecoveryRequired || c.Binding != "" {
		t.Fatal("recovery leaked binding")
	}
	fresh, e := s.Create(ctx, first.Key)
	if e != nil || get(fresh.Token) == alias {
		t.Fatal("unrelated exchange inherited identity")
	}
	if e = s.Revoke(ctx, fresh.Token); e != nil {
		t.Fatal(e)
	}
	if _, e = s.Renew(ctx, fresh.Token, next.Key); e == nil {
		t.Fatal("revoked session renewed")
	}
}

func TestRenewalDoesNotStrandPendingReplay(t *testing.T) {
	ctx := t.Context()
	s, e := Open(filepath.Join(t.TempDir(), "sessions.db"), bytes.Repeat([]byte{5}, 32), time.Hour)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	c, e := s.Create(ctx, bytes.Repeat([]byte{6}, 48))
	if e != nil {
		t.Fatal(e)
	}
	req := session.ReplayRequest{Token: c.Token, Fingerprint: strings.Repeat("b", 64), LeaseSeconds: 30}
	claim, e := s.BeginReplay(ctx, req)
	if e != nil || claim.State != "owner" {
		t.Fatal(e)
	}
	nextKey := bytes.Repeat([]byte{7}, 48)
	if _, e = s.Renew(ctx, c.Token, nextKey); e == nil {
		t.Fatal("retired a token with an in-flight claim")
	}
	if e = s.CompleteReplay(ctx, session.ReplayCompletion{Token: c.Token, Fingerprint: req.Fingerprint, Owner: claim.Owner, Body: []byte(`{"result_code":1,"ret_data":{}}`)}); e != nil {
		t.Fatal(e)
	}
	if _, e = s.Renew(ctx, c.Token, nextKey); e != nil {
		t.Fatal("renewal after completion", e)
	}
}

func TestMissingFamilyRejected(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "sessions.db"), bytes.Repeat([]byte{9}, 32), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := t.Context()
	c, err := s.Create(ctx, bytes.Repeat([]byte{2}, 48))
	if err != nil {
		t.Fatal(err)
	}
	// An authenticated traffic key alone cannot establish a login family.
	hash := tokenHash(c.Token)
	blob, err := s.seal(c.Key, []byte(hash))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.db.Exec("UPDATE sessions SET key_cipher=? WHERE token_hash=?", blob, hash); err != nil {
		t.Fatal(err)
	}
	if _, err = s.LookupScoped(ctx, c.Token, "platform"); err == nil {
		t.Fatal("synthesized a missing family")
	}
	if _, err = s.Renew(ctx, c.Token, c.Key); err == nil {
		t.Fatal("renewed an incomplete session")
	}
}
