// SPDX-License-Identifier: GPL-3.0-only

package adapter

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"time"

	"blustone-transport/internal/observability"
	"blustone-transport/internal/session"
)

func (h *Handler) invalidateForRecovery(parent context.Context, token string) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), 5*time.Second)
	defer cancel()
	_ = h.sessions.Invalidate(ctx, token)
}
func (h *Handler) finishReplay(parent context.Context, in session.ReplayCompletion) error {
	// A client disconnect must not cancel bookkeeping after a possible backend
	// commit. Preserve correlation values while using a separate short deadline.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), 5*time.Second)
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
	var waiting time.Time
	defer func() {
		if !waiting.IsZero() {
			observability.ReplayWait(r, time.Since(waiting))
		}
	}()
	for {
		out, err := h.replay.BeginReplay(r.Context(), in)
		if err != nil {
			observability.Replay(r, "error")
			h.invalidateForRecovery(r.Context(), c.Token)
			h.respond(w, r, c, true, 200, failureEnvelope(3))
			return session.ReplayCompletion{}, true
		}
		switch out.State {
		case "owner":
			observability.Replay(r, "owner")
			return session.ReplayCompletion{Token: c.Token, Fingerprint: in.Fingerprint, Owner: out.Owner}, false
		case "completed":
			observability.Replay(r, "cached")
			h.respond(w, r, c, true, 200, out.Body)
			clear(out.Body)
			return session.ReplayCompletion{}, true
		case "pending":
			if waiting.IsZero() {
				waiting = time.Now()
			}
			observability.Replay(r, "waiting")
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
