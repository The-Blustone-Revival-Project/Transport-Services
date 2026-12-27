// SPDX-License-Identifier: GPL-3.0-only

package adapter

import (
	"blustone-transport/internal/routecatalog"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCatalogGroupsAndOverrides(t *testing.T) {
	seen := map[string]bool{}
	for _, name := range routecatalog.Groups() {
		paths, _ := routecatalog.Paths(name)
		for _, path := range paths {
			if seen[path] {
				t.Fatalf("duplicate %s", path)
			}
			seen[path] = true
		}
		if len(paths) > 0 {
			paths[0] = "changed"
			fresh, _ := routecatalog.Paths(name)
			if fresh[0] == "changed" {
				t.Fatal("catalog mutable")
			}
		}
	}
	if len(seen) != 275 {
		t.Fatalf("catalog count %d", len(seen))
	}
	c := Config{Worlds: map[string]World{"world.example": {ID: 4, Backend: "world"}}, Routes: []Route{{Path: "/card_handler/ToggleLock", Response: "data"}}}
	routes, err := compileRoutes(c)
	if err != nil {
		t.Fatal(err)
	}
	if len(routes) != 229 {
		t.Fatalf("game count %d", len(routes))
	}
	for _, r := range routes {
		if !r.Protected {
			t.Fatal("unprotected default")
		}
	}
	r := routes["/card_handler/ToggleLock"]
	if r.Upstream != "" || !r.Game || r.Response != "data" {
		t.Fatal(r)
	}
}

func TestInvalidRouteConfiguration(t *testing.T) {
	plain := false
	cases := []Config{
		{Backends: map[string]string{"world": "https://world.example"}, Groups: map[string]Group{"game": {Backend: "world"}}},
		{Routes: []Route{{Path: "/game", Upstream: "https://world.example/game", Protected: &plain}}},
		{Routes: []Route{{Path: "/shared_secret/Exchange", Upstream: "https://world.example"}}},
		{Backends: map[string]string{"x": "https://world.example/path"}},
		{Groups: map[string]Group{"game": {Backend: "missing"}}},
		{Backends: map[string]string{"x": "https://world.example"}, Groups: map[string]Group{"unknown": {Backend: "x"}}},
		{Routes: []Route{{Path: "/game", Upstream: "https://world.example"}, {Path: "/game", Upstream: "https://world.example"}}},
	}
	for i, c := range cases {
		if _, err := compileRoutes(c); err == nil {
			t.Errorf("case %d accepted", i)
		}
	}
}

func TestDiscoveryForwardingHasNoSessionDependency(t *testing.T) {
	const response = `{"result_code":1002,"ret_data":{"res_ver":9007199254740993,"pv_url":"https://example.test"}}`
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.Header.Get("X-Blustone-Discovery-Probe") != "" {
			t.Error("client supplied probe marker reached PV")
		}
		if string(body) != "res_ver=7" || r.URL.Path != "/launcher/GetBaseInfo" {
			t.Error("discovery request altered")
		}
		io.WriteString(w, response)
	}))
	defer backend.Close()
	h, err := New(Config{Backends: map[string]string{"platform": backend.URL}, Routes: []Route{{Path: "/launcher/GetBaseInfo", Backend: "platform"}}}, nil, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("POST", "/launcher/GetBaseInfo", strings.NewReader("res_ver=7"))
	r.Header.Set("X-Blustone-Discovery-Probe", "1")
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 200 || w.Body.String() != response || w.Header().Get("PV-Signature") != "" {
		t.Fatal("discovery response changed", w.Code, w.Body.String())
	}
}

func TestPublishedDiscoveryRoutes(t *testing.T) {
	for _, file := range []string{"routes.demo.json", "routes.platformv.json"} {
		body, e := os.ReadFile(filepath.Join("..", "..", "config", file))
		if e != nil {
			t.Fatal(e)
		}
		var cfg Config
		if e = json.Unmarshal(body, &cfg); e != nil {
			t.Fatal(e)
		}
		routes, e := compileRoutes(cfg)
		if e != nil {
			t.Fatal(e)
		}
		d := routes["/launcher/GetBaseInfo"]
		if d.Protected || d.ReplayGuard || d.Response != "envelope" {
			t.Fatal("incorrect pre-session discovery configuration")
		}
		if !routes["/v2/account/RegisterGuest"].ReplayGuard || routes["/v2/account/Login"].ReplayGuard {
			t.Fatal("account replay policies changed")
		}
		if file == "routes.platformv.json" {
			n := routes["/account/ConfirmNickname"]
			if !n.Protected || n.Response != "envelope" || n.ReplayGuard || n.Upstream != "https://accounts:8090/account/ConfirmNickname" {
				t.Fatal("incorrect nickname route profile")
			}
		}
		if file == "routes.platformv.json" && d.Upstream != "https://accounts:8090/launcher/GetBaseInfo" {
			t.Fatal("wrong discovery backend")
		}
	}
}
