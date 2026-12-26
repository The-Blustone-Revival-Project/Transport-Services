// SPDX-License-Identifier: GPL-3.0-only
package adapter

import (
	"bytes"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"blustone-transport/internal/app"
	"blustone-transport/internal/devpki"
	"blustone-transport/internal/secure"
	"blustone-transport/internal/storage"
)

func TestWorldDestinations(t *testing.T) {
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
	session, err := db.Create(t.Context(), key)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	handles := map[string][]string{}
	upstream := func(label string) string {
		tls, e := secure.Server(filepath.Join(dir, "session-service.crt"), filepath.Join(dir, "session-service.key"), filepath.Join(dir, "ca.crt"))
		if e != nil {
			t.Fatal(e)
		}
		s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			expectedIP := ""
			if label == "pv" && (r.URL.Path == "/v2/account/Login" || r.URL.Path == "/v2/account/RegisterGuest") {
				expectedIP = "192.0.2.55"
			}
			if r.Header.Get(clientIPHeader) != expectedIP {
				t.Error("wrong client IP boundary", label, r.URL.Path)
			}
			handles[label] = append(handles[label], r.Header.Get("X-Blustone-Session"))
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"result_code":1,"ret_data":{}}`)
		}))
		s.TLS = tls
		s.StartTLS()
		t.Cleanup(s.Close)
		return s.URL
	}
	identity := BackendTLS{CAFile: filepath.Join(dir, "ca.crt"), CertFile: filepath.Join(dir, "adapter-a.crt"), KeyFile: filepath.Join(dir, "adapter-a.key")}
	login := identity
	login.PlatformLogin = true
	guard := true
	cfg := Config{
		Backends:      map[string]string{"pv": upstream("pv"), "a": upstream("a"), "b": upstream("b")},
		BackendTLS:    map[string]BackendTLS{"a": identity, "b": identity, "pv": login},
		Groups:        map[string]Group{"game": {Paths: []string{"/mission/Start"}}},
		Routes:        []Route{{Path: "/mission/Start", ReplayGuard: &guard, ReplayScope: "shared"}, {Path: "/v2/account/Login", Backend: "pv"}, {Path: "/v2/account/RegisterGuest", Backend: "pv"}, {Path: "/account/ConfirmNickname", Backend: "pv"}},
		PlatformHosts: []string{"pv.example"},
		Worlds:        map[string]World{"test.example": {4, "a"}, "second.example": {5, "b"}},
	}
	handler, err := New(cfg, db, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	if err != nil {
		t.Fatal(err)
	}
	call := func(host, path string, want int) {
		t.Helper()
		req := protectedRequest(t, key)
		req.Host = host
		req.RemoteAddr = "192.0.2.55:1874"
		req.Header.Set(clientIPHeader, "198.51.100.2")
		req.Header.Set("PV-AccessToken", session.Token)
		req.Header.Set("X-Forwarded-Host", "test.example")
		req.Header.Set("X-Blustone-Session", "bogus")
		req.URL.Path = path
		resp := httptest.NewRecorder()
		handler.ServeHTTP(resp, req)
		if resp.Code != want {
			t.Fatal(host, path, resp.Code)
		}
	}
	call("pv.example", "/v2/account/Login", 200)
	call("pv.example", "/v2/account/RegisterGuest", 200)
	call("pv.example", "/account/ConfirmNickname", 200)
	call("pv.example", "/mission/Start", 404)
	call("unknown.example", "/mission/Start", 404)
	call("TEST.example:80", "/mission/Start", 200)
	call("test.example", "/mission/Start", 200)
	call("second.example", "/mission/Start", 200)
	mu.Lock()
	defer mu.Unlock()
	if len(handles["a"]) != 1 || len(handles["b"]) != 1 || len(handles["pv"]) != 3 || handles["pv"][1] != handles["pv"][0] || handles["pv"][2] != "" {
		t.Fatal("wrong destination, binding leak, or replay collision")
	}
	seen := map[string]bool{}
	for label, scope := range map[string]string{"a": "world:4", "b": "world:5", "pv": "platform"} {
		want, e := db.LookupScoped(t.Context(), session.Token, scope)
		if e != nil || len(want.Binding) != 64 || handles[label][0] != want.Binding || seen[want.Binding] {
			t.Fatal("incorrect binding", label)
		}
		seen[want.Binding] = true
	}
}

func TestExampleWorldProfile(t *testing.T) {
	var c Config
	if err := app.JSONFile("../../config/routes.worlds.example.json", &c); err != nil {
		t.Fatal(err)
	}
	routes, err := compileRoutes(c)
	if err != nil {
		t.Fatal(err)
	}
	h := &Handler{routes: routes, sessions: &storage.SQLite{}}
	if err = h.configureHosts(c); err != nil {
		t.Fatal(err)
	}
	if route := routes["/v2/account/Login"]; route.Scope != "platform" {
		t.Fatal("login scope missing")
	}
	for host, w := range c.Worlds {
		dest, ok := h.destination(host)
		route, found := h.routeFor(dest, "/card_handler/RankUpEquipment")
		if !ok || !found || route.Backend != w.Backend || route.Scope != dest.scope || !route.Protected {
			t.Fatal("promotion not scoped to world", host)
		}
	}
	login := c.BackendTLS["platform"]
	login.PlatformLogin = false
	c.BackendTLS["platform"] = login
	if e := h.configureHosts(c); e == nil {
		t.Fatal("unbound login configuration accepted")
	}
	c.Groups["game"] = Group{Backend: "game"}
	if _, err = compileRoutes(c); err == nil {
		t.Fatal("default game destination accepted")
	}
	delete(c.Groups, "game")
	c.Routes = append(c.Routes, Route{Path: "/card_handler/RankUpEquipment", Backend: "platform"})
	if _, err = compileRoutes(c); err == nil {
		t.Fatal("world override redirected to platform")
	}
}

func TestRemovedAdapterOptionsRejected(t *testing.T) {
	path := filepath.Join(t.TempDir(), "routes.json")
	for _, old := range []string{`{"preserve_session":false}`, `{"backend_tls":{"world":{"session_binding":true}}}`} {
		if err := os.WriteFile(path, []byte(old), 0600); err != nil {
			t.Fatal(err)
		}
		if err := app.JSONFile(path, &Config{}); err == nil {
			t.Fatal("obsolete transport option silently accepted")
		}
	}
}
