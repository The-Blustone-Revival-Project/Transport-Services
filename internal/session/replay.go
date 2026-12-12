// SPDX-License-Identifier: GPL-3.0-only

package session

import (
	"context"
	"time"
)

// Replay records contain no request body. Fingerprint identifies exact verified
// form bytes and route within one transport token, not a universal operation ID.
type ReplayRequest struct {
	Token        string `json:"token"`
	Fingerprint  string `json:"fingerprint"`
	LeaseSeconds int    `json:"lease_seconds"`
}

// ReplayResult grants a new dispatch owner or describes an existing operation.
// Owner is an internal completion capability, never an account/client token.
// Body is a logical JSON envelope; the adapter applies wire protection again.
type ReplayResult struct {
	State      string    `json:"state"` // owner, pending, completed, recovery
	Owner      string    `json:"owner,omitempty"`
	LeaseUntil time.Time `json:"lease_until,omitempty"`
	Body       []byte    `json:"body,omitempty"`
}

// ReplayCompletion is submitted before sending the first response to the client.
// Uncertain means the backend outcome cannot be established; Body is then ignored
// and the session becomes recovery-only instead of allowing another execution.
type ReplayCompletion struct {
	Token       string `json:"token"`
	Fingerprint string `json:"fingerprint"`
	Owner       string `json:"owner"`
	Body        []byte `json:"body,omitempty"`
	Uncertain   bool   `json:"uncertain,omitempty"`
}

// ReplayService coordinates dispatches across adapters. Expired ownership does
// not authorize takeover: an unresolved operation must require recovery.
type ReplayService interface {
	BeginReplay(context.Context, ReplayRequest) (ReplayResult, error)
	CompleteReplay(context.Context, ReplayCompletion) error
}
