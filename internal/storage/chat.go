// SPDX-License-Identifier: GPL-3.0-only
package storage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

// A revoked/rotated token closes only sockets using that exact token.
// The outbox survives broker downtime; grants expire sooner than its TTL.
func (s *SQLite) EnableChat(ctx context.Context) error {
	_, e := s.db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS socket_revocations(id TEXT PRIMARY KEY, at INTEGER);
 CREATE TRIGGER IF NOT EXISTS socket_end AFTER UPDATE OF revoked ON sessions WHEN old.revoked=0 AND new.revoked<>0 BEGIN
 INSERT OR IGNORE INTO socket_revocations VALUES(old.token_hash,unixepoch());END;`)
	return e
}
func (s *SQLite) PublishChat(ctx context.Context, client *http.Client, url string) error {
	if _, e := s.db.ExecContext(ctx, "DELETE FROM socket_revocations WHERE at<=unixepoch()-600"); e != nil {
		return e
	}
	rows, e := s.db.QueryContext(ctx, "SELECT id,at FROM socket_revocations ORDER BY at LIMIT 64")
	if e != nil {
		return e
	}
	defer rows.Close()
	type entry struct {
		id string
		at int64
	}
	var pending []entry
	for rows.Next() {
		var v entry
		if err := rows.Scan(&v.id, &v.at); err != nil {
			return err
		}
		pending = append(pending, v)
	}
	if e = rows.Err(); e != nil {
		return e
	}
	for _, v := range pending {
		digest := sha256.Sum256([]byte(v.id))
		id := hex.EncodeToString(digest[:])
		body, _ := json.Marshal(map[string]any{"at": time.Unix(v.at, 0).UTC(), "ttl_seconds": 600, "payload": map[string]string{"type": "chat.revoke.v1", "id": id}})
		r, e := http.NewRequestWithContext(ctx, "POST", url, bytes.NewReader(body))
		if e != nil {
			return e
		}
		r.Header.Set("Idempotency-Key", id)
		r.Header.Set("Content-Type", "application/json")
		res, e := client.Do(r)
		if e != nil {
			return e
		}
		res.Body.Close()
		if res.StatusCode != 200 {
			return fmt.Errorf("revocation queue HTTP %d", res.StatusCode)
		}
		if _, e = s.db.ExecContext(ctx, "DELETE FROM socket_revocations WHERE id=?", v.id); e != nil {
			return e
		}
	}
	return nil
}
