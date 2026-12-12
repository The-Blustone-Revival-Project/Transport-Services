// SPDX-License-Identifier: GPL-3.0-only

package storage

import (
	"context"
	"errors"
	"time"

	"blustone-transport/internal/session"
)

type rateConfig struct {
	enabled bool
	limit   int
	window  time.Duration
	code    int
}

// ConfigureRate runs before serving. Quotas share the same authoritative SQLite
// service as sessions; they are not independently reset at each adapter.
func (s *SQLite) ConfigureRate(enabled bool, limit int, window time.Duration, code int) error {
	if limit < 1 || limit > 100000 || window < time.Second || window > time.Hour || (code != 26 && code != 6 && code != 14) {
		return errors.New("invalid rate policy")
	}
	s.rate = rateConfig{enabled: enabled, limit: limit, window: window, code: code}
	return nil
}

// CheckRate admits at most limit requests in (now-window,now], across all API
// paths. Rejections consume no additional slots, so flooding cannot push the
// retry deadline farther away. Timestamp bins retain millisecond precision.
func (s *SQLite) CheckRate(ctx context.Context, token string) (session.RateDecision, error) {
	c := s.rate
	out := session.RateDecision{Enabled: c.enabled, Allowed: true, Limit: c.limit, WindowMS: c.window.Milliseconds(), ResultCode: c.code}
	if !c.enabled {
		return out, nil
	}
	if len(token) != 43 {
		return out, session.ErrNotFound
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	now := s.now().UTC()
	hash := tokenHash(token)
	var state int
	if err = tx.QueryRowContext(ctx, "SELECT revoked FROM sessions WHERE token_hash=? AND expires_at>? AND revoked IN (0,2)", hash, now.Unix()).Scan(&state); err != nil {
		return out, err
	}
	if state == 2 {
		// Recovery must remain deliverable even when this token has exhausted
		// its quota. This also covers invalidation racing an earlier lookup.
		out.Allowed = false
		out.ResultCode = 3
		return out, nil
	}
	cutoff := now.Add(-c.window).UnixMilli()
	if _, err = tx.ExecContext(ctx, "DELETE FROM rate_events WHERE at_ms<=?", cutoff); err != nil {
		return out, err
	}
	var first int64
	// Count and insert share the transaction and the service's single SQLite
	// connection, so concurrent adapters cannot each admit the last free slot.
	if err = tx.QueryRowContext(ctx, "SELECT COALESCE(SUM(count),0),COALESCE(MIN(at_ms),0) FROM rate_events WHERE token_hash=? AND at_ms>?", hash, cutoff).Scan(&out.Count, &first); err != nil {
		return out, err
	}
	if out.Count >= c.limit {
		out.Allowed = false
		out.RetryAfterMS = first + c.window.Milliseconds() - now.UnixMilli()
	} else {
		_, err = tx.ExecContext(ctx, "INSERT INTO rate_events(token_hash,at_ms,count) VALUES(?,?,1) ON CONFLICT(token_hash,at_ms) DO UPDATE SET count=count+1", hash, now.UnixMilli())
		if err != nil {
			return out, err
		}
		out.Count++
	}
	return out, tx.Commit()
}
