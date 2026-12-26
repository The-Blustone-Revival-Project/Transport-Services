// SPDX-License-Identifier: GPL-3.0-only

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

// Context is a snapshot of private transport state, not player authentication.
// Callers own the returned key copy and clear it after use. JSON encoding is for
// the private mTLS API only; it must never be returned on a public client route.
type Context struct {
	// Binding is populated only on a scoped, authorized lookup.
	Binding          string    `json:"binding,omitempty"`
	RateLimitEnabled bool      `json:"rate_limit_enabled,omitempty"`
	RecoveryRequired bool      `json:"recovery_required,omitempty"`
	Token            string    `json:"token"`
	Key              []byte    `json:"key"`
	CreatedAt        time.Time `json:"created_at"`
	ExpiresAt        time.Time `json:"expires_at"`
	Generation       uint64    `json:"generation"`
}

// Service keeps hard revocation separate from authenticated recovery: Revoke
// denies key access, while Invalidate retains a key only for terminal responses.
type Service interface {
	Create(context.Context, []byte) (Context, error)
	LookupScoped(context.Context, string, string) (Context, error)
	Renew(context.Context, string, []byte) (Context, error)
	Revoke(context.Context, string) error
	Invalidate(context.Context, string) error
	Ping(context.Context) error
}
