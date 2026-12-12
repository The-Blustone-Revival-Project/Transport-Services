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
type ReplayResult struct {
	State      string    `json:"state"` // owner, pending, completed, recovery
	Owner      string    `json:"owner,omitempty"`
	LeaseUntil time.Time `json:"lease_until,omitempty"`
	Body       []byte    `json:"body,omitempty"`
}
type ReplayCompletion struct {
	Token       string `json:"token"`
	Fingerprint string `json:"fingerprint"`
	Owner       string `json:"owner"`
	Body        []byte `json:"body,omitempty"`
	Uncertain   bool   `json:"uncertain,omitempty"`
}
type ReplayService interface {
	BeginReplay(context.Context, ReplayRequest) (ReplayResult, error)
	CompleteReplay(context.Context, ReplayCompletion) error
}
