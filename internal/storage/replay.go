// SPDX-License-Identifier: GPL-3.0-only

package storage

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"sync"
	"time"

	"blustone-transport/internal/session"
)

type cachedReplay struct {
	body    []byte
	expires int64
}
type replayCache struct {
	// The mutex coordinates the volatile body map with committed SQLite
	// transitions. It does not make multiple session-service processes safe.
	sync.Mutex
	durable  bool
	ttl      time.Duration
	maxBytes int64
	memory   map[string]cachedReplay
}

// ConfigureReplay must run before serving. Pending markers and completion
// tombstones are always durable; only completed response-body storage is optional.
func (s *SQLite) ConfigureReplay(durable bool, ttl time.Duration, maxBytes int64) error {
	if ttl < time.Second || ttl > 7*24*time.Hour || maxBytes < 1024 || maxBytes > 1<<30 {
		return errors.New("invalid replay cache configuration")
	}
	s.replay = &replayCache{durable: durable, ttl: ttl, maxBytes: maxBytes, memory: map[string]cachedReplay{}}
	if !durable {
		// Switching to volatile responses discards previously retained bodies,
		// never their durable completion tombstones.
		_, err := s.db.Exec("UPDATE replays SET response=NULL")
		return err
	}
	return nil
}

func validFingerprint(value string) bool {
	b, e := hex.DecodeString(value)
	return e == nil && len(b) == 32 && len(value) == 64
}

func (s *SQLite) pruneReplay(ctx context.Context, now int64) error {
	// Keep tombstones until their parent context expires. Expiring a body must
	// never turn a previously dispatched request into a new operation.
	_, err := s.db.ExecContext(ctx, "DELETE FROM replays WHERE session_hash NOT IN (SELECT token_hash FROM sessions WHERE expires_at>?)", now)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, "UPDATE replays SET response=NULL WHERE response_expires<=? AND response IS NOT NULL", now)
	for key, c := range s.replay.memory {
		if c.expires <= now {
			clear(c.body)
			delete(s.replay.memory, key)
		}
	}
	return err
}

// BeginReplay commits ownership before dispatch. Every existing fingerprint is
// either still waiting, replayable, or recovery-only; it is never re-owned.
func (s *SQLite) BeginReplay(ctx context.Context, in session.ReplayRequest) (session.ReplayResult, error) {
	if len(in.Token) != 43 || !validFingerprint(in.Fingerprint) || in.LeaseSeconds < 1 || in.LeaseSeconds > 600 {
		return session.ReplayResult{}, errors.New("invalid replay request")
	}
	c := s.replay
	c.Lock()
	defer c.Unlock()
	now := s.now().UTC().Unix()
	if err := s.pruneReplay(ctx, now); err != nil {
		return session.ReplayResult{}, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return session.ReplayResult{}, err
	}
	defer tx.Rollback()
	hash := tokenHash(in.Token)
	var state int
	var sessionExpiry int64
	err = tx.QueryRowContext(ctx, "SELECT revoked,expires_at FROM sessions WHERE token_hash=? AND expires_at>? AND revoked IN (0,2)", hash, now).Scan(&state, &sessionExpiry)
	if errors.Is(err, sql.ErrNoRows) {
		return session.ReplayResult{}, session.ErrNotFound
	}
	if err != nil {
		return session.ReplayResult{}, err
	}
	if state == 2 {
		return session.ReplayResult{State: "recovery"}, nil
	}
	var status, owner string
	var lease, expiry int64
	var blob []byte
	err = tx.QueryRowContext(ctx, "SELECT state,owner,lease_until,response_expires,response FROM replays WHERE session_hash=? AND fingerprint=?", hash, in.Fingerprint).Scan(&status, &owner, &lease, &expiry, &blob)
	if errors.Is(err, sql.ErrNoRows) {
		var total, perSession int
		if err = tx.QueryRowContext(ctx, "SELECT COUNT(*),COALESCE(SUM(CASE WHEN session_hash=? THEN 1 ELSE 0 END),0) FROM replays", hash).Scan(&total, &perSession); err != nil {
			return session.ReplayResult{}, err
		}
		if total >= 100000 || perSession >= 4096 {
			return session.ReplayResult{}, errors.New("replay ledger capacity reached")
		}
		random := make([]byte, 16)
		if _, err = rand.Read(random); err != nil {
			return session.ReplayResult{}, err
		}
		owner = hex.EncodeToString(random)
		lease = now + int64(in.LeaseSeconds)
		_, err = tx.ExecContext(ctx, "INSERT INTO replays(session_hash,fingerprint,state,owner,lease_until,response_expires) VALUES(?,?,'pending',?,?,0)", hash, in.Fingerprint, owner, lease)
		if err == nil {
			err = tx.Commit()
		}
		return session.ReplayResult{State: "owner", Owner: owner, LeaseUntil: time.Unix(lease, 0).UTC()}, err
	}
	if err != nil {
		return session.ReplayResult{}, err
	}
	if status == "pending" && lease > now {
		return session.ReplayResult{State: "pending", LeaseUntil: time.Unix(lease, 0).UTC()}, nil
	}
	if status == "completed" && expiry > now {
		var body []byte
		if c.durable && len(blob) > 0 {
			body, err = s.open(blob, []byte("replay:"+hash+":"+in.Fingerprint))
		} else if !c.durable {
			body = append([]byte(nil), c.memory[hash+in.Fingerprint].body...)
		}
		if err != nil {
			return session.ReplayResult{}, err
		}
		if len(body) > 0 {
			return session.ReplayResult{State: "completed", Body: body}, nil
		}
	}
	// Expired lease, lost volatile body, or expired response: outcome may already
	// have committed. Never grant another dispatch owner for this fingerprint.
	_, err = tx.ExecContext(ctx, "UPDATE sessions SET revoked=2 WHERE token_hash=? AND revoked=0", hash)
	if err == nil {
		err = tx.Commit()
	}
	return session.ReplayResult{State: "recovery"}, err
}

// CompleteReplay atomically stores a response or records uncertainty. A recovery
// transition is committed before returning its error, so callers must not assume
// that every non-nil error means no database changes occurred.
func (s *SQLite) CompleteReplay(ctx context.Context, in session.ReplayCompletion) error {
	if len(in.Token) != 43 || !validFingerprint(in.Fingerprint) || len(in.Owner) != 32 || (!in.Uncertain && (len(in.Body) == 0 || len(in.Body) > 8<<20)) {
		return errors.New("invalid replay completion")
	}
	c := s.replay
	c.Lock()
	defer c.Unlock()
	now := s.now().UTC().Unix()
	if err := s.pruneReplay(ctx, now); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	hash := tokenHash(in.Token)
	var state, owner string
	var lease int64
	var revoked int
	var sessionExpiry int64
	err = tx.QueryRowContext(ctx, "SELECT r.state,r.owner,r.lease_until,s.revoked,s.expires_at FROM replays r JOIN sessions s ON s.token_hash=r.session_hash WHERE r.session_hash=? AND r.fingerprint=?", hash, in.Fingerprint).Scan(&state, &owner, &lease, &revoked, &sessionExpiry)
	if err != nil {
		return err
	}
	if state != "pending" || owner != in.Owner || revoked != 0 || sessionExpiry <= now {
		return errors.New("replay ownership unavailable")
	}
	uncertain := in.Uncertain || lease <= now
	var used int64
	if c.durable {
		err = tx.QueryRowContext(ctx, "SELECT COALESCE(SUM(length(response)),0) FROM replays").Scan(&used)
	} else {
		for _, entry := range c.memory {
			used += int64(len(entry.body))
		}
	}
	if err != nil {
		return err
	}
	// Reserve GCM overhead too. Capacity exhaustion refuses further dispatch for
	// this session rather than claiming a response was cached when it was not.
	if used+int64(len(in.Body))+64 > c.maxBytes {
		uncertain = true
	}
	var blob []byte
	if !uncertain && c.durable {
		blob, err = s.seal(in.Body, []byte("replay:"+hash+":"+in.Fingerprint))
		if err != nil {
			return err
		}
	}
	expiry := now + int64(c.ttl/time.Second)
	if expiry > sessionExpiry {
		expiry = sessionExpiry
	}
	if uncertain {
		_, err = tx.ExecContext(ctx, "UPDATE sessions SET revoked=2 WHERE token_hash=? AND revoked=0", hash)
		if err == nil {
			_, err = tx.ExecContext(ctx, "UPDATE replays SET state='uncertain' WHERE session_hash=? AND fingerprint=?", hash, in.Fingerprint)
		}
	} else {
		_, err = tx.ExecContext(ctx, "UPDATE replays SET state='completed',response_expires=?,response=? WHERE session_hash=? AND fingerprint=?", expiry, blob, hash, in.Fingerprint)
	}
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		return err
	}
	if uncertain {
		return errors.New("replay outcome requires recovery")
	}
	if !c.durable {
		c.memory[hash+in.Fingerprint] = cachedReplay{append([]byte(nil), in.Body...), expiry}
	}
	return nil
}
