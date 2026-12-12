package adapter

import (
	"blustone-transport/internal/session"
	"net/http"
)

func (h *Handler) allowRate(w http.ResponseWriter, r *http.Request, c session.Context) bool {
	if !c.RateLimitEnabled {
		return true
	}
	rate, ok := h.sessions.(session.RateService)
	if !ok {
		h.respond(w, r, c, true, 200, failureEnvelope(14))
		return false
	}
	d, err := rate.CheckRate(r.Context(), c.Token)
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
