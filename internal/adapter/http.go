// SPDX-License-Identifier: GPL-3.0-only

// Package adapter applies the PV wire protocol around explicit backend routes.
// It does not implement player authentication or any game/account business API.
package adapter

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"

	"blustone-transport/internal/observability"
	"blustone-transport/internal/protocol"
	"blustone-transport/internal/session"
	"blustone-transport/internal/sessionapi"
)

// Handler authenticates public transport before any application request is sent.
type Handler struct {
	probe                       discoveryProbeCache
	web                         *webAdapter
	clientIP                    ClientIPConfig
	hosts                       map[string]destination
	sessions                    session.Service
	replay                      session.ReplayService
	replayLease                 int
	routes                      map[string]compiledRoute
	client                      *http.Client
	backendClients              map[string]*http.Client
	requestLimit, responseLimit int64
}

// New validates routes and loads backend TLS identities before serving traffic.
func New(config Config, sessions session.Service, logger *slog.Logger, transport http.RoundTripper) (http.Handler, error) {
	if err := config.ClientIP.validate(); err != nil {
		return nil, err
	}
	timeout, err := config.Timeout()
	if err != nil {
		return nil, err
	}
	if config.MaxRequestBytes == 0 {
		config.MaxRequestBytes = 1 << 20
	}
	if config.MaxResponseBytes == 0 {
		config.MaxResponseBytes = 8 << 20
	}
	if config.MaxRequestBytes < 256 || config.MaxRequestBytes > 64<<20 || config.MaxResponseBytes < 256 || config.MaxResponseBytes > 64<<20 {
		return nil, errors.New("invalid body limits")
	}
	if transport == nil {
		transport = &http.Transport{MaxIdleConnsPerHost: 32, IdleConnTimeout: 30 * time.Second}
	}
	routes, err := compileRoutes(config)
	if err != nil {
		return nil, err
	}
	h := &Handler{sessions: sessions, routes: routes, requestLimit: config.MaxRequestBytes, responseLimit: config.MaxResponseBytes, client: &http.Client{Transport: transport, Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	h.clientIP = config.ClientIP
	h.replay, _ = sessions.(session.ReplayService)
	h.replayLease = int((timeout+time.Second-1)/time.Second) + 10
	for _, route := range routes {
		if route.ReplayGuard && h.replay == nil {
			return nil, errors.New("replay service required for guarded routes")
		}
	}
	h.backendClients, err = backendClients(config, transport, timeout)
	if err != nil {
		return nil, err
	}
	if err = h.configureHosts(config); err != nil {
		return nil, err
	}
	if config.WebHost != "" {
		route, ok := routes["/pv_account/get_token"]
		svc, available := sessions.(session.WebService)
		_, used := h.hosts[config.WebHost]
		origin := strings.TrimRight(config.Backends[route.Backend], "/")
		if !ok || used || !available || !validHost(config.WebHost) ||
			!route.Protected || route.Game || route.Scope != "platform" ||
			h.backendClients[route.Backend] == nil || route.Upstream != origin+"/pv_account/get_token" {
			return nil, errors.New("invalid web adapter")
		}
		h.web = &webAdapter{config.WebHost, origin, h.backendClients[route.Backend], svc}
	}
	known := map[string]bool{"/shared_secret/Exchange": true}
	if h.web != nil {
		for path := range webRoutes {
			known[path] = true
		}
	}
	for path := range routes {
		known[path] = true
	}
	return observability.HTTP(logger, known, false, h), nil
}

func publicError(w http.ResponseWriter, status, code int) {
	observability.Result(w, code)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"result_code": code, "ret_data": nil})
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if h.web != nil && r.Host == h.web.host {
		h.web.serve(w, r)
		return
	}
	dest, allowed := h.destination(r.Host)
	if !allowed && r.URL.Path != "/healthz" && r.URL.Path != "/readyz" {
		publicError(w, 404, resultInvalidParam)
		return
	}
	if r.URL.Path == "/launcher/GetBaseInfo" {
		w.Header().Set("X-Blustone-Discovery-Origin", "primary")
		if r.Method == http.MethodGet {
			h.discoveryProbe(w, r)
			return
		}
	}
	if r.URL.Path == "/healthz" || r.URL.Path == "/readyz" {
		if r.Method != "GET" {
			w.WriteHeader(405)
			return
		}
		if r.URL.Path == "/readyz" && h.sessions.Ping(r.Context()) != nil {
			w.WriteHeader(503)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
		return
	}
	if r.Method != "POST" {
		w.Header().Set("Allow", "POST")
		publicError(w, 405, resultInvalidParam)
		return
	}
	if r.URL.RawQuery != "" {
		publicError(w, 400, resultInvalidParam)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, h.requestLimit)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		publicError(w, 413, resultInvalidParam)
		return
	}
	defer clear(body)
	r = r.WithContext(sessionapi.WithRequestID(r.Context(), r.Header.Get("X-Request-ID")))
	if r.URL.Path == "/shared_secret/Exchange" {
		h.exchange(w, r, body)
		return
	}
	route, ok := h.routeFor(dest, r.URL.Path)
	if !ok {
		publicError(w, 404, resultInvalidParam)
		return
	}
	var ctx session.Context
	var plaintext []byte
	// A context lookup renews inactivity before signature verification. Only a
	// fully verified request may be parsed or dispatched; lookup is not login.
	if route.Protected {
		media, _, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if e != nil || media != "application/octet-stream" {
			publicError(w, 400, resultInvalidParam)
			return
		}
		ctx, err = h.sessions.LookupScoped(r.Context(), r.Header.Get("PV-AccessToken"), route.Scope)
		if errors.Is(err, session.ErrNotFound) {
			publicError(w, 401, 3)
			return
		}
		if err != nil {
			publicError(w, 503, resultServerFailure)
			return
		}
		defer clear(ctx.Key)
		plaintext, err = protocol.Open(ctx.Key, body, r.Header.Get("PV-Signature"))
		if err != nil {
			publicError(w, 400, resultInvalidParam)
			return
		}
		defer clear(plaintext)
		observability.Session(r, ctx.Key, ctx.Token)
		if ctx.RecoveryRequired {
			observability.Recovery(r)
			h.respond(w, r, ctx, true, 200, failureEnvelope(3))
			return
		}
	} else {
		// An explicitly plain route must not accidentally forward ciphertext.
		media, _, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if e != nil || media != "application/x-www-form-urlencoded" || r.Header.Get("PV-Signature") != "" {
			publicError(w, 400, resultInvalidParam)
			return
		}
		plaintext = body
	}
	if _, err = url.ParseQuery(string(plaintext)); err != nil {
		h.respond(w, r, ctx, route.Protected, 400, failureEnvelope(resultInvalidParam))
		return
	}
	if route.Protected && !h.allowRate(w, r, ctx) {
		return
	}
	// Ordering matters: authenticate first, preserve recovery access, check the
	// aggregate quota, claim replay ownership, then perform backend side effects.
	// Forward exact verified bytes: form ordering and escaping are not rewritten.
	var claim session.ReplayCompletion
	finished := false
	if route.ReplayGuard {
		var handled bool
		scope := route.ReplayScope
		if scope == "" {
			scope = route.Upstream
		}
		claim, handled = h.beginReplay(w, r, ctx, scope, plaintext)
		if handled {
			return
		}
		// A cancellation or panic after claiming ownership must not silently lose
		// the durable pending marker. Completion uses an independent short context.
		defer func() {
			if !finished {
				claim.Uncertain = true
				_ = h.finishReplay(r.Context(), claim)
			}
		}()
	}
	failBackend := func(code int) {
		if route.ReplayGuard {
			claim.Uncertain = true
			if h.finishReplay(r.Context(), claim) != nil {
				h.invalidateForRecovery(r.Context(), ctx.Token)
			}
			finished = true
			h.respond(w, r, ctx, true, 200, failureEnvelope(3))
			return
		}
		h.backendFailure(w, r, ctx, route.Protected, code)
	}
	request, err := http.NewRequestWithContext(r.Context(), "POST", route.Upstream, strings.NewReader(string(plaintext)))
	if err != nil {
		failBackend(resultServerFailure)
		return
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("X-Request-ID", r.Header.Get("X-Request-ID"))
	request.Header.Set("Accept", "application/json")
	// Build from the validated exchange only. Never copy a public header.
	if route.Scope != "" {
		if len(ctx.Binding) != 64 {
			failBackend(resultServerFailure)
			return
		}
		request.Header.Set("X-Blustone-Session", ctx.Binding)
		// Only configureHosts can grant the dedicated platform login scope.
		if route.Scope == "platform" && route.Protected && strings.HasPrefix(route.Upstream, "https://") {
			h.clientIP.forward(request.Header, r)
		}
	}
	client := h.client
	if specific := h.backendClients[route.Backend]; specific != nil {
		client = specific
	}
	backendStart := time.Now()
	response, err := client.Do(request)
	if err != nil {
		observability.BackendDuration(r, time.Since(backendStart))
		failBackend(classifyBackendError(err))
		return
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		observability.BackendDuration(r, time.Since(backendStart))
		failBackend(resultServerFailure)
		return
	}
	result, err := io.ReadAll(io.LimitReader(response.Body, h.responseLimit+1))
	observability.BackendDuration(r, time.Since(backendStart))
	if err != nil {
		failBackend(classifyBackendError(err))
		return
	}
	if int64(len(result)) > h.responseLimit || !json.Valid(result) {
		failBackend(resultServerFailure)
		return
	}
	defer clear(result)
	// Data mode is success-only wrapping. Envelope mode preserves business errors;
	// neither mode controls encryption, which is handled independently by respond.
	if route.Response == "data" {
		result = append(append([]byte(`{"result_code":1,"ret_data":`), result...), '}')
		defer clear(result)
	} else {
		var envelope map[string]json.RawMessage
		if json.Unmarshal(result, &envelope) != nil {
			failBackend(resultServerFailure)
			return
		}
		var code int
		if json.Unmarshal(envelope["result_code"], &code) != nil || len(envelope["ret_data"]) == 0 {
			failBackend(resultServerFailure)
			return
		}
	}
	if h.web != nil && r.URL.Path == "/pv_account/get_token" && !h.web.register(r, ctx.Token, result, response.Header) {
		failBackend(resultServerFailure)
		return
	}
	if route.ReplayGuard {
		claim.Body = result
		if err = h.finishReplay(r.Context(), claim); err != nil {
			// A lost completion acknowledgement is ambiguous, even if persistence
			// succeeded. Attempt session invalidation; never send an uncached success.
			h.invalidateForRecovery(r.Context(), ctx.Token)
			finished = true
			h.respond(w, r, ctx, true, 200, failureEnvelope(3))
			return
		}
		finished = true
		observability.Replay(r, "completed")
	}
	h.respond(w, r, ctx, route.Protected, 200, result)
}

func (h *Handler) exchange(w http.ResponseWriter, r *http.Request, body []byte) {
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil {
		publicError(w, 400, resultInvalidParam)
		return
	}
	var parent string
	// The client factory conditionally protects exchanges after it already has
	// a context. Authenticate with the old context, then return the new raw DER
	// signed with the newly derived key. Other in-flight old requests may finish.
	if media == "application/octet-stream" {
		old, e := h.sessions.LookupScoped(r.Context(), r.Header.Get("PV-AccessToken"), "")
		if errors.Is(e, session.ErrNotFound) {
			publicError(w, 401, 3)
			return
		}
		if e != nil {
			publicError(w, 503, resultServerFailure)
			return
		}
		defer clear(old.Key)
		decoded, e := protocol.Open(old.Key, body, r.Header.Get("PV-Signature"))
		if e != nil {
			publicError(w, 400, resultInvalidParam)
			return
		}
		defer clear(decoded)
		observability.Session(r, old.Key, old.Token)
		if old.RecoveryRequired {
			observability.Recovery(r)
			h.respond(w, r, old, true, 200, failureEnvelope(3))
			return
		}
		if !h.allowRate(w, r, old) {
			return
		}
		parent = old.Token
		body = decoded
	} else if media != "application/x-www-form-urlencoded" || r.Header.Get("PV-Signature") != "" {
		publicError(w, 400, resultInvalidParam)
		return
	}
	fields, err := url.ParseQuery(string(body))
	if err != nil || len(fields) != 1 || len(fields["publicKey"]) != 1 {
		publicError(w, 400, resultInvalidParam)
		return
	}
	response, key, err := protocol.Exchange(fields.Get("publicKey"))
	if err != nil {
		publicError(w, 400, resultInvalidParam)
		return
	}
	defer clear(key)
	var ctx session.Context
	if parent != "" {
		ctx, err = h.sessions.Renew(r.Context(), parent, key)
	} else {
		ctx, err = h.sessions.Create(r.Context(), key)
	}
	if err != nil {
		publicError(w, 503, resultServerFailure)
		return
	}
	defer clear(ctx.Key)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("PV-AccessToken", ctx.Token)
	w.Header().Set("PV-Signature", protocol.Sign(key, response))
	observability.Result(w, 1)
	_, _ = w.Write(response)
}

func (h *Handler) respond(w http.ResponseWriter, r *http.Request, ctx session.Context, protected bool, status int, body []byte) {
	var envelope struct {
		Code *int `json:"result_code"`
	}
	if json.Unmarshal(body, &envelope) == nil && envelope.Code != nil {
		observability.Result(w, *envelope.Code)
		if *envelope.Code == 3 {
			observability.Replay(r, "recovery")
		}
	}
	if !protected {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write(body)
		return
	}
	encoding := ""
	for _, part := range strings.Split(r.Header.Get("Accept-Encoding"), ",") {
		part = strings.TrimSpace(part)
		if part == "x-pv2-secure-v2" {
			encoding = part
			break
		}
		if part == "x-pv2-secure-v1" {
			encoding = part
		}
	}
	ciphertext, signature, err := protocol.ProtectResponse(ctx.Key, body, encoding)
	if err != nil {
		publicError(w, 500, resultServerFailure)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("PV-AccessToken", ctx.Token)
	w.Header().Set("PV-Signature", signature)
	if encoding != "" {
		w.Header().Set("Content-Encoding", encoding)
	}
	w.WriteHeader(status)
	_, _ = w.Write(ciphertext)
}
