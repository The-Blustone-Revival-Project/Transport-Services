// SPDX-License-Identifier: GPL-3.0-only
package storage

import (
	"blustone-transport/internal/session"
	"context"
	"database/sql"
	"errors"
)

// Web never calls Lookup. Loading a page must not prolong a native login.
// A conditional update serializes first redemption across competing browsers.
func (s *SQLite) Web(ctx context.Context, g session.WebGrant) (int64, error) {
	now := s.now().Unix()
	if len(g.Alias) != 43 {
		return 0, session.ErrNotFound
	}
	const active = `SELECT s.token_hash FROM sessions s WHERE s.token_hash=? AND revoked=0 AND expires_at>?
 AND NOT EXISTS(SELECT 1 FROM replays WHERE session_hash=s.token_hash AND state='pending' AND lease_until<=?)`
	var expires int64
	var err error
	switch {
	case len(g.Native) == 43 && g.Device == "" && !g.Open && g.Lifetime >= 1 && g.Lifetime <= 31*86400:
		err = s.db.QueryRowContext(ctx, `INSERT INTO web_grants(alias,expires,parent) SELECT ?,?,token_hash FROM (`+active+`) RETURNING expires`, g.Alias, now+int64(g.Lifetime), tokenHash(g.Native), now, now).Scan(&expires)
	case g.Native == "" && len(g.Device) == 43 && g.Lifetime == 0:
		const where = ` WHERE alias=? AND expires>? AND EXISTS(
 SELECT 1 FROM sessions s WHERE s.token_hash=web_grants.parent AND s.revoked=0 AND s.expires_at>?
 AND NOT EXISTS(SELECT 1 FROM replays WHERE session_hash=s.token_hash AND state='pending' AND lease_until<=?))`
		err = s.db.QueryRowContext(ctx, "SELECT expires FROM web_grants"+where+" AND device=?", g.Alias, now, now, now, g.Device).Scan(&expires)
		if g.Open && errors.Is(err, sql.ErrNoRows) {
			err = s.db.QueryRowContext(ctx, "UPDATE web_grants SET device=?"+where+" AND device='' RETURNING expires", g.Device, g.Alias, now, now, now).Scan(&expires)
		}
	default:
		return 0, session.ErrNotFound
	}
	if errors.Is(err, sql.ErrNoRows) {
		return 0, session.ErrNotFound
	}
	return expires, err
}
