// SPDX-License-Identifier: GPL-3.0-only

// Package sessionapi is the private mTLS transport-context interface. It is a
// restoration API, not an endpoint called by the game client.
package sessionapi

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"time"

	"blustone-transport/internal/observability"
	"blustone-transport/internal/session"
)

// Policy maps one certificate URI SAN to explicit operations. A trusted CA alone
// grants no access. Lookup reveals a transport key, so only transport operators
// should receive it; ordinary game backends receive no session-store permission.
type Policy map[string][]string

// Policy files are reloaded per request, so disabling an identity also denies
// requests on existing keep-alive connections. File errors fail closed.
func FilePolicy(path string) func() (Policy, error) {
	return func() (Policy, error) {
		b, e := os.ReadFile(path)
		if e != nil {
			return nil, e
		}
		var p Policy
		e = json.Unmarshal(b, &p)
		return p, e
	}
}

func authorized(r *http.Request, p Policy, operation string) bool {
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 {
		return false
	}
	cert := r.TLS.PeerCertificates[0]
	if time.Now().Before(cert.NotBefore) || !time.Now().Before(cert.NotAfter) {
		return false
	}
	// Exactly one URI identity is required; identities are never read from headers.
	if len(cert.URIs) != 1 {
		return false
	}
	for _, op := range p[cert.URIs[0].String()] {
		if op == operation {
			return true
		}
	}
	return false
}

func reply(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
func fail(w http.ResponseWriter, status int, code string) {
	reply(w, status, map[string]string{"error": code})
}
func decode(w http.ResponseWriter, r *http.Request, value any) bool {
	return decodeLimit(w, r, value, 4096)
}
func decodeLimit(w http.ResponseWriter, r *http.Request, value any, limit int64) bool {
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if d.Decode(value) != nil {
		fail(w, 400, "invalid_request")
		return false
	}
	if d.Decode(new(any)) != io.EOF {
		fail(w, 400, "invalid_request")
		return false
	}
	return true
}

func Handler(store session.Service, policy func() (Policy, error), logger *slog.Logger) http.Handler {
	mux := http.NewServeMux()
	guard := func(operation string, next http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			p, err := policy()
			if err != nil {
				fail(w, 503, "authorization_unavailable")
				return
			}
			if !authorized(r, p, operation) {
				fail(w, 403, "service_forbidden")
				return
			}
			next(w, r)
		}
	}
	mux.HandleFunc("POST /v1/sessions", guard("create", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Key []byte `json:"key"`
		}
		if !decode(w, r, &in) {
			return
		}
		defer clear(in.Key)
		if len(in.Key) != 48 {
			fail(w, 400, "invalid_key")
			return
		}
		out, err := store.Create(r.Context(), in.Key) // A fresh exchange never accepts a parent identity.
		if err != nil {
			fail(w, 503, "store_unavailable")
			return
		}
		defer clear(out.Key)
		reply(w, 201, out)
	}))
	mux.HandleFunc("POST /v1/sessions/renew", guard("create", guard("lookup", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Token string `json:"token"`
			Key   []byte `json:"key"`
		}
		if !decode(w, r, &in) {
			return
		}
		defer clear(in.Key)
		if len(in.Key) != 48 || len(in.Token) != 43 {
			fail(w, 400, "invalid_request")
			return
		}
		out, err := store.Renew(r.Context(), in.Token, in.Key)
		if errors.Is(err, session.ErrNotFound) {
			fail(w, 404, "context_unavailable")
			return
		}
		if err != nil {
			fail(w, 503, "store_unavailable")
			return
		}
		defer clear(out.Key)
		reply(w, 201, out)
	})))
	mux.HandleFunc("POST /v1/sessions/web", guard("web", func(w http.ResponseWriter, r *http.Request) {
		var in session.WebGrant
		if !decode(w, r, &in) {
			return
		}
		service, ok := store.(session.WebService)
		if !ok {
			fail(w, 503, "store_unavailable")
			return
		}
		expires, err := service.Web(r.Context(), in)
		if errors.Is(err, session.ErrNotFound) {
			fail(w, 404, "context_unavailable")
			return
		}
		if err != nil {
			fail(w, 503, "store_unavailable")
			return
		}
		reply(w, 200, expires)
	}))
	// PV may identify a family. Only the isolated socket adapter may
	// retrieve a frame key. Neither grant permits renewal or HTTP lookup.
	for _, op := range []string{"identify", "chat-key"} {
		mux.HandleFunc("POST /v1/sessions/"+op, guard(op, func(w http.ResponseWriter, r *http.Request) {
			var in struct {
				Token string `json:"token"`
			}
			if !decode(w, r, &in) {
				return
			}
			if len(in.Token) != 43 && !(op == "identify" && len(in.Token) == 64) {
				fail(w, 404, "context_unavailable")
				return
			}
			inspector, ok := store.(interface {
				Inspect(context.Context, string) ([]byte, []byte, time.Time, error)
			})
			if !ok {
				fail(w, 503, "inspection_unavailable")
				return
			}
			key, family, expiry, err := inspector.Inspect(r.Context(), in.Token)
			defer clear(key)
			if errors.Is(err, session.ErrNotFound) {
				fail(w, 404, "context_unavailable")
				return
			}
			if err != nil {
				fail(w, 503, "store_unavailable")
				return
			}
			if op == "identify" {
				reply(w, 200, map[string]any{"family_hash": family, "expires_at": expiry})
				return
			}
			reply(w, 200, map[string]any{"key": key, "expires_at": expiry})
		}))
	}
	mux.HandleFunc("POST /v1/sessions/lookup", guard("lookup", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Scope string `json:"scope,omitempty"`
			Token string `json:"token"`
		}
		if !decode(w, r, &in) {
			return
		}
		if in.Scope != "" {
			p, e := policy()
			if e != nil {
				fail(w, 503, "authorization_unavailable")
				return
			}
			if !session.ValidScope(in.Scope) || !authorized(r, p, "binding:"+in.Scope) {
				fail(w, 403, "service_forbidden")
				return
			}
		}
		out, err := store.LookupScoped(r.Context(), in.Token, in.Scope)
		if errors.Is(err, session.ErrNotFound) {
			fail(w, 404, "context_unavailable")
			return
		}
		if err != nil {
			fail(w, 503, "store_unavailable")
			return
		}
		defer clear(out.Key)
		reply(w, 200, out)
	}))
	mux.HandleFunc("POST /v1/sessions/revoke", guard("revoke", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Token string `json:"token"`
		}
		if !decode(w, r, &in) {
			return
		}
		if store.Revoke(r.Context(), in.Token) != nil {
			fail(w, 503, "store_unavailable")
			return
		}
		w.WriteHeader(204)
	}))
	mux.HandleFunc("POST /v1/sessions/invalidate", guard("invalidate", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Token string `json:"token"`
		}
		if !decode(w, r, &in) {
			return
		}
		if store.Invalidate(r.Context(), in.Token) != nil {
			fail(w, 503, "store_unavailable")
			return
		}
		w.WriteHeader(204)
	}))
	mux.HandleFunc("POST /v1/replays/begin", guard("replay", func(w http.ResponseWriter, r *http.Request) {
		var in session.ReplayRequest
		if !decode(w, r, &in) {
			return
		}
		tracker, ok := store.(session.ReplayService)
		if !ok {
			fail(w, 503, "replay_unavailable")
			return
		}
		out, err := tracker.BeginReplay(r.Context(), in)
		if err != nil {
			fail(w, 503, "replay_unavailable")
			return
		}
		defer clear(out.Body)
		reply(w, 200, out)
	}))
	mux.HandleFunc("POST /v1/sessions/rate", guard("rate", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Token string `json:"token"`
		}
		if !decode(w, r, &in) {
			return
		}
		rate, ok := store.(session.RateService)
		if !ok {
			fail(w, 503, "rate_unavailable")
			return
		}
		out, err := rate.CheckRate(r.Context(), in.Token)
		if err != nil {
			fail(w, 503, "rate_unavailable")
			return
		}
		reply(w, 200, out)
	}))
	mux.HandleFunc("POST /v1/replays/complete", guard("replay", func(w http.ResponseWriter, r *http.Request) {
		var in session.ReplayCompletion
		if !decodeLimit(w, r, &in, 12<<20) {
			return
		}
		defer clear(in.Body)
		tracker, ok := store.(session.ReplayService)
		if !ok {
			fail(w, 503, "replay_unavailable")
			return
		}
		if tracker.CompleteReplay(r.Context(), in) != nil {
			fail(w, 503, "replay_unavailable")
			return
		}
		w.WriteHeader(204)
	}))
	mux.HandleFunc("GET /healthz", guard("health", func(w http.ResponseWriter, r *http.Request) { reply(w, 200, map[string]string{"status": "ok"}) }))
	mux.HandleFunc("GET /readyz", guard("health", func(w http.ResponseWriter, r *http.Request) {
		if store.Ping(r.Context()) != nil {
			fail(w, 503, "store_unavailable")
			return
		}
		reply(w, 200, map[string]string{"status": "ready"})
	}))
	return observability.HTTP(logger, map[string]bool{"/v1/sessions": true, "/v1/sessions/web": true, "/v1/sessions/renew": true, "/v1/sessions/identify": true, "/v1/sessions/chat-key": true, "/v1/sessions/lookup": true, "/v1/sessions/revoke": true, "/v1/sessions/invalidate": true, "/v1/sessions/rate": true, "/v1/replays/begin": true, "/v1/replays/complete": true}, true, mux)
}

type Client struct {
	base string
	http *http.Client
}

func NewClient(base string, config *tls.Config) (*Client, error) {
	u, err := url.Parse(base)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return nil, errors.New("session URL must be an HTTPS origin")
	}
	if config == nil || config.InsecureSkipVerify || len(config.Certificates) == 0 || config.RootCAs == nil {
		return nil, errors.New("verified mutual TLS required")
	}
	return &Client{base: u.Scheme + "://" + u.Host, http: &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: config.Clone(), MaxIdleConnsPerHost: 16, IdleConnTimeout: 30 * time.Second}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

type requestIDKey struct{}

func WithRequestID(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, requestIDKey{}, id)
}

func (c *Client) call(ctx context.Context, method, path string, input, output any) error {
	var body bytes.Buffer
	if input != nil {
		if err := json.NewEncoder(&body).Encode(input); err != nil {
			return err
		}
	}
	defer clear(body.Bytes())
	r, err := http.NewRequestWithContext(ctx, method, c.base+path, &body)
	if err != nil {
		return err
	}
	r.Header.Set("Content-Type", "application/json")
	if id, ok := ctx.Value(requestIDKey{}).(string); ok {
		r.Header.Set("X-Request-ID", id)
	}
	resp, err := c.http.Do(r)
	if err != nil {
		return errors.New("session service connection failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode == 404 {
		return session.ErrNotFound
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return errors.New("session service rejected request")
	}
	if output != nil {
		limit := int64(4096)
		if path == "/v1/replays/begin" {
			limit = 12 << 20
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
		if err != nil || int64(len(b)) > limit {
			return errors.New("invalid session response")
		}
		defer clear(b)
		if err = json.Unmarshal(b, output); err != nil {
			return errors.New("invalid session response")
		}
	}
	return nil
}
func (c *Client) Create(ctx context.Context, key []byte) (session.Context, error) {
	var out session.Context
	err := c.call(ctx, "POST", "/v1/sessions", struct {
		Key []byte `json:"key"`
	}{key}, &out)
	return out, err
}
func (c *Client) Lookup(ctx context.Context, token string) (session.Context, error) {
	return c.LookupScoped(ctx, token, "")
}
func (c *Client) LookupScoped(ctx context.Context, token, scope string) (session.Context, error) {
	var out session.Context
	err := c.call(ctx, "POST", "/v1/sessions/lookup", map[string]string{"token": token, "scope": scope}, &out)
	return out, err
}
func (c *Client) Renew(ctx context.Context, token string, key []byte) (session.Context, error) {
	var out session.Context
	err := c.call(ctx, "POST", "/v1/sessions/renew", map[string]any{"token": token, "key": key}, &out)
	return out, err
}
func (c *Client) Revoke(ctx context.Context, token string) error {
	return c.call(ctx, "POST", "/v1/sessions/revoke", struct {
		Token string `json:"token"`
	}{token}, nil)
}
func (c *Client) Invalidate(ctx context.Context, token string) error {
	return c.call(ctx, "POST", "/v1/sessions/invalidate", struct {
		Token string `json:"token"`
	}{token}, nil)
}
func (c *Client) Ping(ctx context.Context) error { return c.call(ctx, "GET", "/readyz", nil, nil) }

func (c *Client) CheckRate(ctx context.Context, token string) (session.RateDecision, error) {
	var out session.RateDecision
	err := c.call(ctx, "POST", "/v1/sessions/rate", struct {
		Token string `json:"token"`
	}{token}, &out)
	return out, err
}

func (c *Client) BeginReplay(ctx context.Context, in session.ReplayRequest) (session.ReplayResult, error) {
	var out session.ReplayResult
	err := c.call(ctx, "POST", "/v1/replays/begin", in, &out)
	return out, err
}
func (c *Client) CompleteReplay(ctx context.Context, in session.ReplayCompletion) error {
	return c.call(ctx, "POST", "/v1/replays/complete", in, nil)
}

func (c *Client) Web(ctx context.Context, g session.WebGrant) (int64, error) {
	var expires int64
	err := c.call(ctx, "POST", "/v1/sessions/web", g, &expires)
	return expires, err
}
