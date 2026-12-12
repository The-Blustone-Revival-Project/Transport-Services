package adapter

import (
	"blustone-transport/internal/observability"
	"blustone-transport/internal/session"
	"errors"
	"net/http"
)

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
