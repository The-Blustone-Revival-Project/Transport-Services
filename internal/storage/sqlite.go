// SPDX-License-Identifier: GPL-3.0-only

// Package storage owns the SQLite database. Adapters use the private session API
// instead of opening this file. Keys are encrypted with a mounted AES-GCM key.
package storage

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"blustone-transport/internal/session"
	_ "modernc.org/sqlite"
)

type SQLite struct {
	path   string
	db     *sql.DB
	aead   cipher.AEAD
	ttl    time.Duration
	now    func() time.Time
	replay *replayCache
	rate   rateConfig
}

func Open(path string, master []byte, ttl time.Duration) (*SQLite, error) {
	if len(master) != 32 || ttl <= 0 {
		return nil, errors.New("invalid storage key or session lifetime")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err = f.Close(); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	for _, statement := range []string{
		"PRAGMA journal_mode=WAL", "PRAGMA busy_timeout=5000", "PRAGMA synchronous=FULL",
		"PRAGMA temp_store=MEMORY",
		`CREATE TABLE IF NOT EXISTS sessions (
		 token_hash TEXT PRIMARY KEY, key_cipher BLOB NOT NULL,
		 created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
		 generation INTEGER NOT NULL DEFAULT 1, revoked INTEGER NOT NULL DEFAULT 0)`,
		`CREATE TABLE IF NOT EXISTS web_grants(alias TEXT PRIMARY KEY, parent TEXT NOT NULL, device TEXT NOT NULL DEFAULT '', expires INTEGER NOT NULL)`,
		"CREATE INDEX IF NOT EXISTS web_parent ON web_grants(parent)",
		"CREATE INDEX IF NOT EXISTS sessions_expiry ON sessions(expires_at)",
		`CREATE TABLE IF NOT EXISTS rate_events(token_hash TEXT NOT NULL, at_ms INTEGER NOT NULL, count INTEGER NOT NULL, PRIMARY KEY(token_hash,at_ms))`,
		"CREATE INDEX IF NOT EXISTS rate_events_time ON rate_events(at_ms)",
		`CREATE TABLE IF NOT EXISTS replays (session_hash TEXT NOT NULL, fingerprint TEXT NOT NULL,
		 state TEXT NOT NULL, owner TEXT NOT NULL, lease_until INTEGER NOT NULL,
		 response_expires INTEGER NOT NULL, response BLOB, PRIMARY KEY(session_hash,fingerprint))`,
	} {
		if _, err = db.Exec(statement); err != nil {
			db.Close()
			return nil, err
		}
	}
	block, err := aes.NewCipher(master)
	if err != nil {
		db.Close()
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		db.Close()
		return nil, err
	}
	s := &SQLite{path: path, db: db, aead: aead, ttl: ttl, now: time.Now}
	_ = s.ConfigureReplay(true, 15*time.Minute, 64<<20)
	_ = s.ConfigureRate(false, 100, time.Minute, 26)
	// A persisted canary detects the wrong master key before serving requests.
	if _, err = db.Exec("CREATE TABLE IF NOT EXISTS settings (name TEXT PRIMARY KEY, value BLOB NOT NULL)"); err != nil {
		db.Close()
		return nil, err
	}
	var check []byte
	err = db.QueryRow("SELECT value FROM settings WHERE name='key_check'").Scan(&check)
	if errors.Is(err, sql.ErrNoRows) {
		check, err = s.seal([]byte("blustone-session-store-v1"), []byte("key_check"))
		if err == nil {
			_, err = db.Exec("INSERT INTO settings(name,value) VALUES('key_check',?)", check)
		}
	} else if err == nil {
		var decoded []byte
		decoded, err = s.open(check, []byte("key_check"))
		if err == nil && string(decoded) != "blustone-session-store-v1" {
			err = errors.New("invalid key check")
		}
		clear(decoded)
	}
	if err != nil {
		db.Close()
		return nil, errors.New("unable to open encrypted session store")
	}
	return s, nil
}

func (s *SQLite) Close() error                   { return s.db.Close() }
func (s *SQLite) Ping(ctx context.Context) error { return s.db.PingContext(ctx) }
func tokenHash(token string) string {
	h := sha256.Sum256([]byte(token))
	return hex.EncodeToString(h[:])
}

func (s *SQLite) seal(key, aad []byte) ([]byte, error) {
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return s.aead.Seal(nonce, nonce, key, aad), nil
}
func (s *SQLite) open(blob, aad []byte) ([]byte, error) {
	n := s.aead.NonceSize()
	if len(blob) < n+s.aead.Overhead() {
		return nil, errors.New("invalid stored context")
	}
	return s.aead.Open(nil, blob[:n], blob[n:], aad)
}

func (s *SQLite) Create(ctx context.Context, key []byte) (session.Context, error) {
	return s.create(ctx, "", key)
}

// Retire the predecessor and install the successor in one transaction.
// The caller has already authenticated the exchange with the predecessor.
func (s *SQLite) Renew(ctx context.Context, parent string, key []byte) (session.Context, error) {
	if len(parent) != 43 {
		return session.Context{}, session.ErrNotFound
	}
	return s.create(ctx, parent, key)
}

func (s *SQLite) create(ctx context.Context, parent string, key []byte) (session.Context, error) {
	if len(key) != 48 {
		return session.Context{}, errors.New("derived key must contain 48 bytes")
	}
	random := make([]byte, 32)
	if _, err := rand.Read(random); err != nil {
		return session.Context{}, err
	}
	token := base64.RawURLEncoding.EncodeToString(random)
	hash := tokenHash(token)
	now := s.now().UTC().Truncate(time.Second)
	expires := now.Add(s.ttl).Truncate(time.Second)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return session.Context{}, err
	}
	defer tx.Rollback()
	var family []byte
	if parent != "" {
		old := tokenHash(parent)
		var prev []byte
		// Completion requires an active predecessor. While a guarded mutation
		// owns a replay slot, leave its token intact and let renewal retry.
		err = tx.QueryRowContext(ctx, `UPDATE sessions SET revoked=1 WHERE token_hash=? AND revoked=0 AND expires_at>?
          AND NOT EXISTS(SELECT 1 FROM replays WHERE session_hash=? AND state='pending')
          RETURNING key_cipher`, old, now.Unix(), old).Scan(&prev)
		if errors.Is(err, sql.ErrNoRows) {
			return session.Context{}, session.ErrNotFound
		}
		if err != nil {
			return session.Context{}, err
		}
		plain, e := s.open(prev, []byte(old))
		if e != nil || len(plain) != 80 {
			return session.Context{}, errors.New("invalid parent session")
		}
		defer clear(plain)
		family = plain[48:]
	} else {
		family = make([]byte, 32)
		defer clear(family)
		if _, err = rand.Read(family); err != nil {
			return session.Context{}, err
		}
	}
	blob, err := s.sealContext(key, family, hash)
	if err != nil {
		return session.Context{}, err
	}
	_, err = tx.ExecContext(ctx, "INSERT INTO sessions(token_hash,key_cipher,created_at,expires_at) VALUES(?,?,?,?)", hash, blob, now.Unix(), expires.Unix())
	if err != nil {
		return session.Context{}, err
	}
	if parent != "" {
		// Only authenticated renewal reaches this transaction. Do not reset the
		// initial browser proof or absolute deadline when traffic keys change.
		if _, err = tx.ExecContext(ctx, "UPDATE web_grants SET parent=? WHERE parent=?", hash, tokenHash(parent)); err != nil {
			return session.Context{}, err
		}
	}
	if err = tx.Commit(); err != nil {
		return session.Context{}, err
	}
	return session.Context{Token: token, Key: append([]byte{}, key...), CreatedAt: now, ExpiresAt: expires, Generation: 1}, nil
}

func (s *SQLite) sealContext(key, family []byte, hash string) ([]byte, error) {
	b := make([]byte, 80)
	defer clear(b)
	copy(b, key)
	copy(b[48:], family)
	return s.seal(b, []byte(hash))
}

// Lookup decrypts a valid context and commits its renewed inactivity deadline
// in one transaction. Expired/revoked contexts cannot be resurrected by lookup.
func (s *SQLite) Lookup(ctx context.Context, token string) (session.Context, error) {
	return s.LookupScoped(ctx, token, "")
}
func (s *SQLite) LookupScoped(ctx context.Context, token, scope string) (session.Context, error) {
	if scope != "" && !session.ValidScope(scope) {
		return session.Context{}, errors.New("invalid binding scope")
	}
	if len(token) != 43 {
		return session.Context{}, session.ErrNotFound
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return session.Context{}, err
	}
	defer tx.Rollback()
	now := s.now().UTC().Truncate(time.Second)
	hash := tokenHash(token)
	// After an adapter disappears, an expired dispatch lease makes the entire
	// context recovery-only, including requests to unguarded routes. A pending
	// operation is never taken over by another adapter.
	if _, err = tx.ExecContext(ctx, `UPDATE sessions SET revoked=2 WHERE token_hash=? AND revoked=0
	 AND EXISTS(SELECT 1 FROM replays WHERE session_hash=? AND state='pending' AND lease_until<=?)`, hash, hash, now.Unix()); err != nil {
		return session.Context{}, err
	}
	var blob []byte
	var created, expires int64
	var generation uint64
	var state int
	// Existing integer column: 0 active, 1 hard revoked, 2 recovery-only.
	// This preserves compatibility with databases created by version 1.0.0.
	err = tx.QueryRowContext(ctx, "SELECT key_cipher,created_at,expires_at,generation,revoked FROM sessions WHERE token_hash=? AND revoked IN (0,2) AND expires_at>?", hash, now.Unix()).Scan(&blob, &created, &expires, &generation, &state)
	if errors.Is(err, sql.ErrNoRows) {
		return session.Context{}, session.ErrNotFound
	}
	if err != nil {
		return session.Context{}, err
	}
	plain, err := s.open(blob, []byte(hash))
	if err != nil || len(plain) != 80 {
		return session.Context{}, fmt.Errorf("stored context integrity failure")
	}
	defer clear(plain)
	key := append([]byte(nil), plain[:48]...)
	binding := ""
	if scope != "" && state == 0 {
		binding = session.Binding(plain[48:], scope)
	}
	// Lookup renews inactivity expiry without changing token, key or generation.
	// Never shorten a previously granted expiry after clock/TTL changes.
	if renewed := now.Add(s.ttl).Unix(); state == 0 && renewed > expires {
		expires = renewed
	}
	if _, err = tx.ExecContext(ctx, "UPDATE sessions SET expires_at=? WHERE token_hash=?", expires, hash); err != nil {
		clear(key)
		return session.Context{}, err
	}
	if err = tx.Commit(); err != nil {
		clear(key)
		return session.Context{}, err
	}
	return session.Context{Binding: binding, Token: token, Key: key, CreatedAt: time.Unix(created, 0).UTC(), ExpiresAt: time.Unix(expires, 0).UTC(), Generation: generation, RecoveryRequired: state == 2, RateLimitEnabled: s.rate.enabled}, nil
}

// Invalidate retains the key only to authenticate a terminal response. It never
// resurrects revoked/expired contexts or extends their existing deadline.
func (s *SQLite) Invalidate(ctx context.Context, token string) error {
	_, err := s.db.ExecContext(ctx, "UPDATE sessions SET revoked=2 WHERE token_hash=? AND revoked=0 AND expires_at>?", tokenHash(token), s.now().Unix())
	return err
}

func (s *SQLite) Revoke(ctx context.Context, token string) error {
	_, err := s.db.ExecContext(ctx, "UPDATE sessions SET revoked=1 WHERE token_hash=?", tokenHash(token))
	return err
}

// Purge removes expired records. Revoked records remain until their expiry.
func (s *SQLite) Purge(ctx context.Context) error {
	_, err := s.PurgeExpired(ctx)
	return err
}

// PurgeExpired returns only a count, never token hashes or key material.
func (s *SQLite) PurgeExpired(ctx context.Context) (int64, error) {
	s.replay.Lock()
	defer s.replay.Unlock()
	if _, err := s.db.ExecContext(ctx, "DELETE FROM web_grants WHERE expires<=? OR parent NOT IN (SELECT token_hash FROM sessions WHERE revoked=0 AND expires_at>?)", s.now().Unix(), s.now().Unix()); err != nil {
		return 0, err
	}
	result, err := s.db.ExecContext(ctx, "DELETE FROM sessions WHERE expires_at<=?", s.now().Unix())
	if err != nil {
		return 0, err
	}
	if err = s.pruneReplay(ctx, s.now().Unix()); err != nil {
		return 0, err
	}
	if _, err = s.db.ExecContext(ctx, "DELETE FROM rate_events WHERE token_hash NOT IN (SELECT token_hash FROM sessions) OR at_ms<=?", s.now().Add(-s.rate.window).UnixMilli()); err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

type Stats struct {
	Sessions      int64
	DatabaseBytes int64
	WALBytes      int64
}

// Stats reports approximate file sizes and a current row count. It does not
// checkpoint or compact the database and returns no session identifiers.
func (s *SQLite) Stats(ctx context.Context) (Stats, error) {
	var out Stats
	if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM sessions").Scan(&out.Sessions); err != nil {
		return out, err
	}
	for path, target := range map[string]*int64{s.path: &out.DatabaseBytes, s.path + "-wal": &out.WALBytes} {
		info, err := os.Stat(path)
		if os.IsNotExist(err) && path == s.path+"-wal" {
			continue
		}
		if err != nil {
			return out, err
		}
		*target = info.Size()
	}
	return out, nil
}

// Inspect never renews inactivity. A timed-out replay lease blocks even
// before housekeeping has marked the session recovery-only.
func (s *SQLite) Inspect(ctx context.Context, token string) ([]byte, []byte, time.Time, error) {
	hash, now := tokenHash(token), s.now().Unix()
	if len(token) == 64 {
		if _, e := hex.DecodeString(token); e != nil {
			return nil, nil, time.Time{}, session.ErrNotFound
		}
		hash = token
	} else if len(token) != 43 {
		return nil, nil, time.Time{}, session.ErrNotFound
	}
	var blob []byte
	var expiry int64
	err := s.db.QueryRowContext(ctx, `SELECT key_cipher,expires_at FROM sessions WHERE token_hash=? AND revoked=0 AND expires_at>?
 AND NOT EXISTS(SELECT 1 FROM replays WHERE session_hash=? AND state='pending' AND lease_until<=?)`, hash, now, hash, now).Scan(&blob, &expiry)
	if errors.Is(err, sql.ErrNoRows) {
		err = session.ErrNotFound
	}
	if err != nil {
		return nil, nil, time.Time{}, err
	}
	plain, err := s.open(blob, []byte(hash))
	if err != nil || len(plain) != 80 {
		return nil, nil, time.Time{}, errors.New("invalid sealed session")
	}
	defer clear(plain)
	family := sha256.Sum256(plain[48:])
	return append([]byte(nil), plain[:48]...), family[:], time.Unix(expiry, 0).UTC(), nil
}
