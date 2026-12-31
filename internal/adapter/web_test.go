// SPDX-License-Identifier: GPL-3.0-only
package adapter

import (
	"blustone-transport/internal/devpki"
	"blustone-transport/internal/secure"
	"blustone-transport/internal/session"
	"blustone-transport/internal/sessionapi"
	"blustone-transport/internal/storage"
	"bytes"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestWebAdapter(t *testing.T) {
	dir := t.TempDir()
	if err := devpki.Generate(dir); err != nil {
		t.Fatal(err)
	}
	db, err := storage.Open(filepath.Join(dir, "sessions.db"), bytes.Repeat([]byte{1}, 32), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	key := bytes.Repeat([]byte{7}, 48)
	login, err := db.Create(t.Context(), key)
	if err != nil {
		t.Fatal(err)
	}

	tls, e := secure.Server(filepath.Join(dir, "session-service.crt"), filepath.Join(dir, "session-service.key"), filepath.Join(dir, "ca.crt"))
	if e != nil {
		t.Fatal(e)
	}
	token := strings.Repeat("T", 43)
	pv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/pv_account/get_token" {
			if len(r.Header.Get("X-Blustone-Session")) != 64 {
				t.Error("missing platform scope")
			}
			w.Header().Set("X-Blustone-Web-TTL", "60")
			io.WriteString(w, `{"result_code":1,"ret_data":{"token":"`+token+`"}}`)
			return
		}
		if r.Header.Get("X-Blustone-Web-Session") != session.WebDigest(token) || r.URL.Query().Has("web_token") || r.Header.Get("X-Blustone-Session") != "" || r.Host != "accounts.example" {
			t.Error("bad forwarding")
		}
		if r.URL.Path == "/web/fight-club" {
			http.SetCookie(w, &http.Cookie{Name: "__Host-pv_event", Value: strings.Repeat("E", 43), Secure: true, Path: "/"})
			w.Header().Set("Location", "/events/fight-club/")
			w.WriteHeader(303)
			return
		}
		if r.URL.Path == "/web-api/fight-club" && (len(r.Cookies()) != 1 || r.Cookies()[0].Name != "__Host-pv_event") {
			t.Error("event cookie isolation")
		}
		if r.URL.Path == "/web/account" {
			http.SetCookie(w, &http.Cookie{Name: "__Host-pv_web", Value: strings.Repeat("A", 43), Secure: true, Path: "/"})
			w.Header().Set("Location", "/en/account.html")
			w.WriteHeader(303)
			return
		}
		w.WriteHeader(200)
	}))
	pv.TLS = tls
	pv.StartTLS()
	defer pv.Close()
	cfg := Config{WebHost: "accounts.example", PlatformHosts: []string{"pv.example"}, Backends: map[string]string{"pv": pv.URL}, BackendTLS: map[string]BackendTLS{"pv": {CAFile: filepath.Join(dir, "ca.crt"), CertFile: filepath.Join(dir, "adapter-a.crt"), KeyFile: filepath.Join(dir, "adapter-a.key"), PlatformLogin: true}}, Groups: map[string]Group{"account": {Backend: "pv"}}}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	svc := httptest.NewUnstartedServer(sessionapi.Handler(db, func() (sessionapi.Policy, error) {
		return sessionapi.Policy{"spiffe://blustone.local/adapter-a": {"lookup", "binding:platform", "web", "replay", "rate"}}, nil
	}, logger))
	svc.TLS = tls.Clone()
	svc.StartTLS()
	defer svc.Close()
	creds := cfg.BackendTLS["pv"]
	clientTLS, e := secure.Client(creds.CertFile, creds.KeyFile, creds.CAFile)
	if e != nil {
		t.Fatal(e)
	}
	client, e := sessionapi.NewClient(svc.URL, clientTLS)
	if e != nil {
		t.Fatal(e)
	}
	h, e := New(cfg, client, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	if e != nil {
		t.Fatal(e)
	}
	req := protectedRequest(t, key)
	req.Host = "pv.example"
	req.URL.Path = "/pv_account/get_token"
	req.Header.Set("PV-AccessToken", login.Token)
	h.ServeHTTP(httptest.NewRecorder(), req)
	call := func(path string, cookies []*http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", "https://accounts.example"+path, nil)
		r.Header.Set("X-Blustone-Session", "bogus")
		r.Header.Set("X-Blustone-Web-Session", "bogus")
		for _, c := range cookies {
			r.AddCookie(c)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	launch := "/web/account?web_token=" + token
	w := call(launch, nil)
	if w.Code != 303 || len(w.Result().Cookies()) != 3 {
		t.Fatal(w.Code, w.Header().Get("Location"))
	}
	cookies := w.Result().Cookies()
	if call(launch, nil).Header().Get("Location") != "/en/complete.html#expired" {
		t.Fatal("device changed")
	}
	if call(launch, cookies).Header().Get("Location") != "/en/account.html" || call("/web-api/me", cookies).Code != 200 {
		t.Fatal("same device")
	}
	event := call("/web/fight-club?web_token="+token, cookies)
	if event.Code != 303 || len(event.Result().Cookies()) != 3 {
		t.Fatal("event launch", event.Code)
	}
	ec := append(event.Result().Cookies(), &http.Cookie{Name: "__Host-pv_web", Value: strings.Repeat("A", 43)})
	if call("/web-api/fight-club", ec).Code != 200 {
		t.Fatal("event visit")
	}
	if e := db.Revoke(t.Context(), login.Token); e != nil || call("/web-api/me", cookies).Code != 401 || call("/web-api/fight-club", ec).Code != 401 {
		t.Fatal("revocation", e)
	}
}
