// SPDX-License-Identifier: GPL-3.0-only

package adapter

import (
	"errors"
	"net/http"

	"blustone-transport/internal/observability"
	"blustone-transport/internal/session"
)

// allowRate runs only after signature verification and before replay lookup or
// backend dispatch. A quota rejection is not a completed business operation.
// Disabled policies add no rate RPC; enabled policies fail closed on API errors.
func (h *Handler) allowRate(w http.ResponseWriter, r *http.Request, c session.Context) bool {
	if !c.RateLimitEnabled {
		return true
	}
	rate, ok := h.sessions.(session.RateService)
	if !ok {
		observability.Rate(r, session.RateDecision{}, errors.New("rate unavailable"))
		h.respond(w, r, c, true, 200, failureEnvelope(14))
		return false
	}
	d, err := rate.CheckRate(r.Context(), c.Token)
	observability.Rate(r, d, err)
	if err != nil {
		h.respond(w, r, c, true, 200, failureEnvelope(14))
		return false
	}
	if !d.Allowed {
		h.respond(w, r, c, true, 200, failureEnvelope(d.ResultCode))
		return false
	}
	return true
}
