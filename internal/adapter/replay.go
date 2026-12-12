package adapter

import (
	"blustone-transport/internal/session"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"time"
)

func (h *Handler) invalidateForRecovery(token string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = h.sessions.Invalidate(ctx, token)
}
func (h *Handler) finishReplay(in session.ReplayCompletion) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return h.replay.CompleteReplay(ctx, in)
}
func (h *Handler) beginReplay(w http.ResponseWriter, r *http.Request, c session.Context, scope string, plain []byte) (session.ReplayCompletion, bool) {
	// Token scopes account-registration retries; path separates operations with
	// identical forms. Exact bytes preserve the verified signature's semantics.
	digest := sha256.New()
	digest.Write([]byte(scope))
	digest.Write([]byte{0})
	digest.Write([]byte(r.URL.Path))
	digest.Write([]byte{0})
	digest.Write(plain)
	in := session.ReplayRequest{Token: c.Token, Fingerprint: hex.EncodeToString(digest.Sum(nil)), LeaseSeconds: h.replayLease}
	for {
		out, err := h.replay.BeginReplay(r.Context(), in)
		if err != nil {
			h.invalidateForRecovery(c.Token)
			h.respond(w, r, c, true, 200, failureEnvelope(3))
			return session.ReplayCompletion{}, true
		}
		switch out.State {
		case "owner":
			return session.ReplayCompletion{Token: c.Token, Fingerprint: in.Fingerprint, Owner: out.Owner}, false
		case "completed":
			h.respond(w, r, c, true, 200, out.Body)
			clear(out.Body)
			return session.ReplayCompletion{}, true
		case "pending":
			// Concurrent duplicates wait for the first owner. Only an expired
			// lease makes a pending request uncertain, never a second execution.
			timer := time.NewTimer(200 * time.Millisecond)
			select {
			case <-r.Context().Done():
				timer.Stop()
				return session.ReplayCompletion{}, true
			case <-timer.C:
			}
		default:
			h.respond(w, r, c, true, 200, failureEnvelope(3))
			return session.ReplayCompletion{}, true
		}
	}
}
