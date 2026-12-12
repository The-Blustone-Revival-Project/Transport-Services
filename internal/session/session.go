// Package session defines the transport-context boundary, independent of SQLite
// and HTTP. Token/key identities are immutable; successful lookups renew inactivity expiry.
// A new key exchange creates a new token.
package session

import (
	"context"
	"errors"
	"time"
)

var ErrNotFound = errors.New("transport context unavailable")

type Context struct {
	RateLimitEnabled bool      `json:"rate_limit_enabled,omitempty"`
	RecoveryRequired bool      `json:"recovery_required,omitempty"`
	Token            string    `json:"token"`
	Key              []byte    `json:"key"`
	CreatedAt        time.Time `json:"created_at"`
	ExpiresAt        time.Time `json:"expires_at"`
	Generation       uint64    `json:"generation"`
}

type Service interface {
	Create(context.Context, []byte) (Context, error)
	Lookup(context.Context, string) (Context, error)
	Revoke(context.Context, string) error
	Invalidate(context.Context, string) error
	Ping(context.Context) error
}
