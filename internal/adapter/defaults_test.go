// SPDX-License-Identifier: GPL-3.0-only

package adapter

import (
	"blustone-transport/internal/routecatalog"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestDefaultConfigurationEnablesEntireCatalog(t *testing.T) {
	file := filepath.Join("..", "..", "config", "routes.demo.json")
	encoded, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var config Config
	if err = json.Unmarshal(encoded, &config); err != nil {
		t.Fatal(err)
	}
	config.ResolveFiles(filepath.Dir(file))
	routes, err := compileRoutes(config)
	if err != nil {
		t.Fatal(err)
	}
	if len(config.Routes) == 0 || config.Routes[0].Path != "/launcher/GetBaseInfo" {
		t.Fatal("discovery is not first configured route")
	}
	discovery, ok := routes["/launcher/GetBaseInfo"]
	if !ok || discovery.Protected || discovery.Upstream != config.Backends["platform"]+"/launcher/GetBaseInfo" {
		t.Fatal("incorrect discovery forwarding")
	}
	for _, group := range routecatalog.Groups() {
		paths, _ := routecatalog.Paths(group)
		backend := "platform"
		if group == "game" {
			backend = "game"
		}
		for _, path := range paths {
			route, ok := routes[path]
			if !ok || !route.Protected || route.Response != "envelope" || route.Upstream != config.Backends[backend]+path {
				t.Errorf("incorrect default route %s: %+v", path, route)
			}
		}
	}
	for _, path := range []string{"/v2/account/BindSNS", "/account/Unbind", "/pv_account/register_push_token"} {
		if _, ok := routes[path]; ok {
			t.Errorf("unimplemented account operation published: %s", path)
		}
	}
	if len(routes) != 277 {
		t.Fatalf("want 275 catalog routes + discovery + demo, got %d", len(routes))
	}
	for path, route := range routes {
		if route.ReplayGuard != (path == "/v2/account/RegisterGuest") {
			t.Errorf("unexpected default replay policy: %s", path)
		}
	}
}
