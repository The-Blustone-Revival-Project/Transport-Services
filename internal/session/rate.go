package session

import "context"

type RateDecision struct {
	Enabled      bool  `json:"enabled"`
	Allowed      bool  `json:"allowed"`
	Count        int   `json:"count"`
	Limit        int   `json:"limit"`
	WindowMS     int64 `json:"window_ms"`
	RetryAfterMS int64 `json:"retry_after_ms"`
	ResultCode   int   `json:"result_code"`
}
type RateService interface {
	CheckRate(context.Context, string) (RateDecision, error)
}
