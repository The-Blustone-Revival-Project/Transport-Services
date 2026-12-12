// SPDX-License-Identifier: GPL-3.0-only

package session

import "context"

// RateDecision describes one admission attempt, not a client-side cooldown.
// Count includes admitted calls only; a rejection never extends RetryAfterMS.
// ResultCode is used only for a rejected request and is not an HTTP status.
type RateDecision struct {
	Enabled      bool  `json:"enabled"`
	Allowed      bool  `json:"allowed"`
	Count        int   `json:"count"`
	Limit        int   `json:"limit"`
	WindowMS     int64 `json:"window_ms"`
	RetryAfterMS int64 `json:"retry_after_ms"`
	ResultCode   int   `json:"result_code"`
}

// RateService is optional at the storage boundary but required by an adapter
// when lookup advertises an enabled quota. All adapters share this authority.
type RateService interface {
	CheckRate(context.Context, string) (RateDecision, error)
}
