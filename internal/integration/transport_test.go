// SPDX-License-Identifier: GPL-3.0-only

package integration

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"log"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"blustone-transport/internal/adapter"
	"blustone-transport/internal/devpki"
	"blustone-transport/internal/protocol"
	"blustone-transport/internal/secure"
	"blustone-transport/internal/sessionapi"
	"blustone-transport/internal/storage"
)

type safeLog struct {
	mu sync.Mutex
	bytes.Buffer
}

func (w *safeLog) Write(b []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.Buffer.Write(b)
}

func TestTwoAdaptersRealMTLSAndSQLite(t *testing.T) {
	certs := t.TempDir()
	if err := devpki.Generate(certs); err != nil {
		t.Fatal(err)
	}
	logs := &safeLog{}
	logger := slog.New(slog.NewJSONHandler(logs, nil))
	store, err := storage.Open(filepath.Join(t.TempDir(), "contexts.db"), bytes.Repeat([]byte{0xe1}, 32), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	policy := sessionapi.Policy{"spiffe://blustone.local/adapter-a": {"create", "lookup", "revoke", "health", "replay"}, "spiffe://blustone.local/adapter-b": {"create", "lookup", "revoke", "health", "replay"}}
	var policyMu sync.RWMutex
	serverTLS, err := secure.Server(filepath.Join(certs, "session-service.crt"), filepath.Join(certs, "session-service.key"), filepath.Join(certs, "ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	ss := httptest.NewUnstartedServer(sessionapi.Handler(store, func() (sessionapi.Policy, error) {
		policyMu.RLock()
		defer policyMu.RUnlock()
		p := sessionapi.Policy{}
		for k, v := range policy {
			p[k] = append([]string{}, v...)
		}
		return p, nil
	}, logger))
	ss.TLS = serverTLS
	ss.Config.ErrorLog = log.New(io.Discard, "", 0)
	ss.StartTLS()
	defer ss.Close()
	client := func(name string) *sessionapi.Client {
		t.Helper()
		conf, e := secure.Client(filepath.Join(certs, name+".crt"), filepath.Join(certs, name+".key"), filepath.Join(certs, "ca.crt"))
		if e != nil {
			t.Fatal(e)
		}
		c, e := sessionapi.NewClient(ss.URL, conf)
		if e != nil {
			t.Fatal(e)
		}
		return c
	}
	aClient, bClient := client("adapter-a"), client("adapter-b")
	if client("untrusted-adapter").Ping(context.Background()) == nil {
		t.Fatal("unregistered certificate authorized")
	}
	// A trusted CA alone is not sufficient: absent client certificates fail TLS.
	noCert := ss.Client()
	noCert.Transport = &http.Transport{TLSClientConfig: &tls.Config{RootCAs: ss.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs}}
	if response, e := noCert.Get(ss.URL + "/readyz"); e == nil {
		response.Body.Close()
		t.Fatal("anonymous session access accepted")
	}
	var calls atomic.Int32
	const form = "message=hello%20world&pvid=1001&otp=synthetic-otp&vs_token=synthetic-login"
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		data, _ := io.ReadAll(r.Body)
		if string(data) != form {
			t.Error("verified plaintext was rewritten")
		}
		if r.Header.Get("PV-AccessToken") != "" || r.Header.Get("PV-Signature") != "" {
			t.Error("transport credential forwarded")
		}
		if r.Header.Get("X-Request-ID") == "" {
			t.Error("missing correlation ID")
		}
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/large" {
			_ = json.NewEncoder(w).Encode(map[string]any{"result_code": 1, "ret_data": map[string]string{"message": "hello world", "padding": strings.Repeat("x", 128<<10)}})
			return
		}
		_, _ = w.Write([]byte(`{"result_code":1,"ret_data":{"message":"hello world"}}`))
	}))
	defer backend.Close()
	guard := true
	config := adapter.Config{Routes: []adapter.Route{{Path: "/demo/echo", Upstream: backend.URL, Response: "envelope"}, {Path: "/demo/guard", Upstream: backend.URL, ReplayGuard: &guard}, {Path: "/demo/large", Upstream: backend.URL + "/large", ReplayGuard: &guard}}}
	ah, err := adapter.New(config, aClient, logger, nil)
	if err != nil {
		t.Fatal(err)
	}
	bh, err := adapter.New(config, bClient, logger, nil)
	if err != nil {
		t.Fatal(err)
	}
	a := httptest.NewServer(ah)
	defer a.Close()
	b := httptest.NewServer(bh)
	defer b.Close()
	private, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(private.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	response, err := http.PostForm(a.URL+"/shared_secret/Exchange", url.Values{"publicKey": {base64.RawURLEncoding.EncodeToString(der)}})
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil || response.StatusCode != 200 {
		t.Fatal("key exchange failed")
	}
	parsed, err := x509.ParsePKIXPublicKey(body)
	if err != nil {
		t.Fatal(err)
	}
	// The parser can return an ECDSA key; its SEC1 bytes are independently used.
	_ = parsed
	public, err := ecdh.P384().NewPublicKey(append([]byte{4}, body[24:]...))
	if err != nil {
		t.Fatal(err)
	}
	shared, err := private.ECDH(public)
	if err != nil {
		t.Fatal(err)
	}
	key := sha512.Sum384(shared)
	token := response.Header.Get("PV-AccessToken")
	if token == "" || !protocol.Verify(key[:], body, response.Header.Get("PV-Signature")) {
		t.Fatal("handshake response integrity failed")
	}
	ciphertext, err := protocol.Encrypt(key[:], []byte(form))
	if err != nil {
		t.Fatal(err)
	}
	sendPath := func(origin, path, signature string) (int, []byte, error) {
		r, e := http.NewRequest("POST", origin+path, bytes.NewReader(ciphertext))
		if e != nil {
			return 0, nil, e
		}
		r.Header.Set("Content-Type", "application/octet-stream")
		r.Header.Set("PV-AccessToken", token)
		r.Header.Set("PV-Signature", signature)
		r.Header.Set("Accept-Encoding", "x-pv2-secure-v3, x-pv2-secure-v1, x-pv2-secure-v2")
		resp, e := http.DefaultClient.Do(r)
		if e != nil {
			return 0, nil, e
		}
		defer resp.Body.Close()
		data, e := io.ReadAll(resp.Body)
		if e != nil {
			return 0, nil, e
		}
		if resp.StatusCode != 200 {
			return resp.StatusCode, data, nil
		}
		encoded, e := protocol.Open(key[:], data, resp.Header.Get("PV-Signature"))
		if e != nil {
			return 0, nil, e
		}
		gz, e := gzip.NewReader(bytes.NewReader(encoded))
		if e != nil {
			return 0, nil, e
		}
		defer gz.Close()
		decoded, e := io.ReadAll(gz)
		return resp.StatusCode, decoded, e
	}
	send := func(origin, signature string) (int, []byte, error) { return sendPath(origin, "/demo/echo", signature) }
	mac := protocol.Sign(key[:], []byte(form))
	if status, body, e := send(b.URL, mac); e != nil || status != 200 || !json.Valid(body) {
		t.Fatalf("cross-adapter request failed: %d %v", status, e)
	}
	before := calls.Load()
	if status, _, e := send(b.URL, "bad-signature"); e != nil || status != 400 {
		t.Fatal("tampered signature accepted")
	}
	if calls.Load() != before {
		t.Fatal("tampered request dispatched")
	}
	// An already-ready client conditionally encrypts a subsequent exchange.
	newPrivate, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	newDER, err := x509.MarshalPKIXPublicKey(newPrivate.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	rekeyForm := []byte(url.Values{"publicKey": {base64.RawURLEncoding.EncodeToString(newDER)}}.Encode())
	rekeyCipher, err := protocol.Encrypt(key[:], rekeyForm)
	if err != nil {
		t.Fatal(err)
	}
	// Renew an independent session. The original token is still needed for
	// the concurrency and replay assertions below.
	parent, err := aClient.Create(t.Context(), key[:])
	if err != nil {
		t.Fatal(err)
	}
	rekeyRequest, _ := http.NewRequest("POST", b.URL+"/shared_secret/Exchange", bytes.NewReader(rekeyCipher))
	rekeyRequest.Header.Set("Content-Type", "application/octet-stream")
	rekeyRequest.Header.Set("PV-AccessToken", parent.Token)
	rekeyRequest.Header.Set("PV-Signature", protocol.Sign(key[:], rekeyForm))
	rekeyResponse, err := http.DefaultClient.Do(rekeyRequest)
	if err != nil {
		t.Fatal(err)
	}
	rekeyBody, err := io.ReadAll(rekeyResponse.Body)
	rekeyResponse.Body.Close()
	if err != nil || rekeyResponse.StatusCode != 200 || len(rekeyBody) != 120 {
		t.Fatal("protected re-exchange failed")
	}
	newPeer, err := ecdh.P384().NewPublicKey(append([]byte{4}, rekeyBody[24:]...))
	if err != nil {
		t.Fatal(err)
	}
	newShared, err := newPrivate.ECDH(newPeer)
	if err != nil {
		t.Fatal(err)
	}
	newKey := sha512.Sum384(newShared)
	if _, e := bClient.Lookup(t.Context(), parent.Token); e == nil {
		t.Fatal("renewed token still accepted")
	}
	if rekeyResponse.Header.Get("PV-AccessToken") == parent.Token || !protocol.Verify(newKey[:], rekeyBody, rekeyResponse.Header.Get("PV-Signature")) {
		t.Fatal("re-exchange did not create a fresh independent context")
	}
	var wg sync.WaitGroup
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			origin := a.URL
			if i%2 == 0 {
				origin = b.URL
			}
			status, body, e := send(origin, mac)
			if e != nil || status != 200 || !bytes.Contains(body, []byte("hello world")) {
				t.Errorf("concurrent request failed: %d %v", status, e)
			}
		}(i)
	}
	wg.Wait()
	before = calls.Load()
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			origin := a.URL
			if i%2 == 0 {
				origin = b.URL
			}
			status, body, e := sendPath(origin, "/demo/guard", mac)
			if e != nil || status != 200 || !bytes.Contains(body, []byte("hello world")) {
				t.Errorf("guarded duplicate failed: %d %v", status, e)
			}
		}(i)
	}
	wg.Wait()
	if calls.Load() != before+1 {
		t.Fatal("concurrent guarded duplicates reached backend more than once")
	}
	before = calls.Load()
	for _, origin := range []string{a.URL, b.URL} {
		status, body, e := sendPath(origin, "/demo/large", mac)
		if e != nil || status != 200 || len(body) < 128<<10 {
			t.Fatal("large cached response did not survive private API", e)
		}
	}
	if calls.Load() != before+1 {
		t.Fatal("large response duplicate dispatched")
	}
	// Invalidation is shared by both adapters; verified requests receive only
	// an authenticated terminal error and must never reach the backend again.
	if err = bClient.Invalidate(context.Background(), token); err == nil {
		t.Fatal("invalidation granted without its explicit policy operation")
	}
	policyMu.Lock()
	policy["spiffe://blustone.local/adapter-b"] = append(policy["spiffe://blustone.local/adapter-b"], "invalidate")
	policyMu.Unlock()
	if err = bClient.Invalidate(context.Background(), token); err != nil {
		t.Fatal(err)
	}
	before = calls.Load()
	for _, origin := range []string{a.URL, b.URL} {
		status, body, e := send(origin, mac)
		var envelope struct {
			Code int `json:"result_code"`
		}
		if e != nil || status != 200 || json.Unmarshal(body, &envelope) != nil || envelope.Code != 3 {
			t.Fatalf("invalidated context did not receive protected code 3: %d %v", status, e)
		}
		if status, _, e = send(origin, "bad-signature"); e != nil || status != 400 {
			t.Fatal("invalidated context skipped request verification")
		}
	}
	if calls.Load() != before {
		t.Fatal("invalidated request reached backend")
	}
	a.Close()
	if status, _, e := send(b.URL, mac); e != nil || status != 200 {
		t.Fatal("remaining adapter lost session")
	}
	// Disable A's identity without breaking B, even with pooled connections.
	policyMu.Lock()
	delete(policy, "spiffe://blustone.local/adapter-a")
	policyMu.Unlock()
	if aClient.Ping(context.Background()) == nil {
		t.Fatal("disabled adapter still authorized")
	}
	if err = bClient.Revoke(context.Background(), token); err != nil {
		t.Fatal(err)
	}
	if status, _, e := send(b.URL, mac); e != nil || status != 401 {
		t.Fatal("revoked token accepted")
	}
	// Rate policy is centrally advertised in lookup, and its private operation
	// requires independent certificate authorization before it can consume quota.
	rateToken := rekeyResponse.Header.Get("PV-AccessToken")
	if _, e := bClient.CheckRate(context.Background(), rateToken); e == nil {
		t.Fatal("rate operation authorized without permission")
	}
	policyMu.Lock()
	policy["spiffe://blustone.local/adapter-b"] = append(policy["spiffe://blustone.local/adapter-b"], "rate")
	policyMu.Unlock()
	if e := store.ConfigureRate(true, 1, time.Minute, 26); e != nil {
		t.Fatal(e)
	}
	lookup, e := bClient.Lookup(context.Background(), rateToken)
	if e != nil || !lookup.RateLimitEnabled {
		t.Fatal("rate policy not advertised", e)
	}
	for i := 0; i < 2; i++ {
		decision, e := bClient.CheckRate(context.Background(), rateToken)
		if e != nil || decision.Allowed != (i == 0) {
			t.Fatal("private rate decision failed", e)
		}
	}
	// Scoped adapters use the same mTLS session API. A partner can look up
	// only its own alias. Exercise protected renewal through an actual adapter.
	if _, err := bClient.LookupScoped(t.Context(), rateToken, "world:4"); err == nil {
		t.Fatal("ordinary lookup exposed alias")
	}
	policyMu.Lock()
	policy["spiffe://blustone.local/adapter-b"] = append(policy["spiffe://blustone.local/adapter-b"], "binding:world:4")
	policyMu.Unlock()
	if _, err := bClient.LookupScoped(t.Context(), rateToken, "platform"); err == nil {
		t.Fatal("world adapter obtained platform family")
	}
	if _, err := bClient.LookupScoped(t.Context(), rateToken, "world:5"); err == nil {
		t.Fatal("wrong world granted")
	}
	oldScope, err := bClient.LookupScoped(t.Context(), rateToken, "world:4")
	if err != nil || len(oldScope.Binding) != 64 {
		t.Fatal("scoped lookup", err)
	}
	if err := store.ConfigureRate(false, 1, time.Minute, 26); err != nil {
		t.Fatal(err)
	}
	encrypted, e := protocol.Encrypt(newKey[:], rekeyForm)
	if e != nil {
		t.Fatal(e)
	}
	renew := httptest.NewRequest("POST", "/shared_secret/Exchange", bytes.NewReader(encrypted))
	renew.Header.Set("Content-Type", "application/octet-stream")
	renew.Header.Set("PV-AccessToken", rateToken)
	renew.Header.Set("PV-Signature", protocol.Sign(newKey[:], rekeyForm))
	result := httptest.NewRecorder()
	bh.ServeHTTP(result, renew)
	nextToken := result.Header().Get("PV-AccessToken")
	current, err := bClient.LookupScoped(t.Context(), nextToken, "world:4")
	if err != nil || result.Code != 200 || nextToken == rateToken || current.Binding != oldScope.Binding || bytes.Equal(current.Key, oldScope.Key) {
		t.Fatal("lost session continuity", result.Code, err)
	}
	if _, e := bClient.Lookup(t.Context(), rateToken); e == nil {
		t.Fatal("retired predecessor accepted")
	}
	logs.mu.Lock()
	text := logs.Buffer.String()
	logs.mu.Unlock()
	for _, secret := range []string{token, oldScope.Binding, nextToken, base64.StdEncoding.EncodeToString(key[:]), "synthetic-otp", "synthetic-login", form} {
		if strings.Contains(text, secret) {
			t.Fatal("secret leaked into logs")
		}
	}
	if !strings.Contains(text, "request_id") {
		t.Fatal("no correlation logging")
	}
	store.Close()
	before = calls.Load()
	if status, _, e := send(b.URL, mac); e != nil || status != 503 {
		t.Fatal("unavailable store did not fail closed")
	}
	if calls.Load() != before {
		t.Fatal("request dispatched without context")
	}
	if response, e := http.Get(b.URL + "/readyz"); e != nil {
		t.Fatal(e)
	} else {
		response.Body.Close()
		if response.StatusCode != 503 {
			t.Fatal("failed store reported ready")
		}
	}
}
