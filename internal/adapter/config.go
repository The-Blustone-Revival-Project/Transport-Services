// SPDX-License-Identifier: GPL-3.0-only

package adapter

import (
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"blustone-transport/internal/routecatalog"
)

// Route selects an exact public path and its backend representation. Protected
// is a pointer so omission means the safe default (true), rather than false.
type Route struct {
	// Empty scope uses the resolved upstream URL. An override deliberately
	// joins adapters for one backend; do not share it across separate worlds.
	ReplayScope string `json:"replay_scope,omitempty"`
	// Guarding is explicit per operation: identical forms can otherwise mean
	// two legitimate actions. Omission leaves replay protection disabled.
	ReplayGuard *bool  `json:"replay_guard,omitempty"`
	Path        string `json:"path"`
	Backend     string `json:"backend,omitempty"`
	Upstream    string `json:"upstream,omitempty"` // optional exact destination override
	Protected   *bool  `json:"protected,omitempty"`
	Response    string `json:"response,omitempty"` // defaults to envelope
}

// Group expands a documented catalog name, or an explicit path subset, into
// exact routes. It never grants a wildcard prefix or adds backend business logic.
type Group struct {
	Backend  string   `json:"backend,omitempty"`
	Response string   `json:"response,omitempty"`
	Paths    []string `json:"paths,omitempty"` // nil selects the documented group's catalog
}

// BackendTLS replaces the shared backend TLS settings for one named backend.
// CAFile is required; CertFile and KeyFile are an optional client identity pair.
type BackendTLS struct {
	PlatformLogin bool   `json:"platform_login,omitempty"`
	CertFile      string `json:"cert_file,omitempty"`
	KeyFile       string `json:"key_file,omitempty"`
	CAFile        string `json:"ca_file"`
}

// World maps a public hostname to a logical PV world and a fixed private backend.
type World struct {
	ID      int32  `json:"world_id"`
	Backend string `json:"backend"`
}

// Config is loaded once at startup. File paths resolve relative to ROUTES_FILE.
type Config struct {
	WebHost          string                `json:"web_host,omitempty"`
	ClientIP         ClientIPConfig        `json:"client_ip,omitzero"`
	Worlds           map[string]World      `json:"worlds,omitempty"`
	PlatformHosts    []string              `json:"platform_hosts,omitempty"`
	BackendTLS       map[string]BackendTLS `json:"backend_tls,omitempty"`
	BackendTimeout   string                `json:"backend_timeout,omitempty"` // Go duration, default 15s
	Backends         map[string]string     `json:"backends,omitempty"`
	Groups           map[string]Group      `json:"groups,omitempty"`
	Routes           []Route               `json:"routes,omitempty"`
	MaxRequestBytes  int64                 `json:"max_request_bytes"`
	MaxResponseBytes int64                 `json:"max_response_bytes"`
}

// Timeout bounds the complete backend exchange, including response-body reads.
func (c Config) Timeout() (time.Duration, error) {
	if c.BackendTimeout == "" {
		return 15 * time.Second, nil
	}
	duration, err := time.ParseDuration(c.BackendTimeout)
	if err != nil || duration < time.Millisecond || duration > 5*time.Minute {
		return 0, errors.New("backend_timeout must be between 1ms and 5m")
	}
	return duration, nil
}

// ResolveFiles makes TLS file paths relative to ROUTES_FILE, not the process's
// working directory. Programmatic callers can supply absolute paths directly.
func (c *Config) ResolveFiles(directory string) {
	for name, settings := range c.BackendTLS {
		for _, file := range []*string{&settings.CertFile, &settings.KeyFile, &settings.CAFile} {
			if *file != "" && !filepath.IsAbs(*file) {
				*file = filepath.Join(directory, *file)
			}
		}
		c.BackendTLS[name] = settings
	}
}

type compiledRoute struct {
	Scope       string
	Game        bool
	ReplayScope string
	ReplayGuard bool
	Backend     string
	Upstream    string
	Protected   bool
	Response    string
}

func validDestination(raw string, origin bool) bool {
	u, err := url.Parse(raw)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" && u.Hostname() != "" && u.User == nil && u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" && (!origin || (u.Path == "" || u.Path == "/"))
}

func validPath(path string) bool {
	u, err := url.ParseRequestURI(path)
	return err == nil && strings.HasPrefix(path, "/") && !strings.HasPrefix(path, "//") && !strings.ContainsAny(path, "%\\?#") && !strings.Contains(path, "..") && u.Path == path && path != "/healthz" && path != "/readyz" && path != "/shared_secret/Exchange"
}

// compileRoutes expands groups first, then applies explicit route overrides.
// Backend identity travels with the destination; a direct URL override clears it.
func compileRoutes(config Config) (map[string]compiledRoute, error) {
	for name, origin := range config.Backends {
		if name == "" || !validDestination(origin, true) {
			return nil, fmt.Errorf("invalid backend origin: %s", name)
		}
	}
	out := map[string]compiledRoute{}
	resolve := func(route Route, prior *compiledRoute) (compiledRoute, error) {
		if !validPath(route.Path) {
			return compiledRoute{}, errors.New("invalid or reserved route path")
		}
		result := compiledRoute{Protected: true, Response: "envelope"}
		if prior != nil {
			result = *prior
		}
		if route.Path == "/launcher/GetBaseInfo" {
			result.Protected = false
		}
		if route.Protected != nil {
			result.Protected = *route.Protected
		}
		if route.ReplayGuard != nil {
			result.ReplayGuard = *route.ReplayGuard
		}
		if len(route.ReplayScope) > 256 || strings.ContainsAny(route.ReplayScope, "\x00\r\n") {
			return compiledRoute{}, errors.New("invalid replay scope")
		}
		if route.ReplayScope != "" {
			result.ReplayScope = route.ReplayScope
		}
		if result.ReplayGuard && !result.Protected {
			return compiledRoute{}, errors.New("replay guard requires protected transport")
		}
		if !result.Protected && route.Path != "/launcher/GetBaseInfo" {
			return compiledRoute{}, errors.New("only discovery may use unprotected forwarding")
		}
		if route.Backend != "" && route.Upstream != "" {
			return compiledRoute{}, errors.New("choose backend or upstream, not both")
		}
		if route.Backend != "" {
			origin, ok := config.Backends[route.Backend]
			if !ok {
				return compiledRoute{}, errors.New("undefined backend")
			}
			result.Upstream = strings.TrimRight(origin, "/") + route.Path
			result.Backend = route.Backend
		} else if route.Upstream != "" {
			result.Upstream = route.Upstream
			result.Backend = ""
		}
		if !result.Game && !validDestination(result.Upstream, false) {
			return compiledRoute{}, errors.New("invalid or missing upstream")
		}
		if route.Response != "" {
			result.Response = route.Response
		}
		if result.Response != "envelope" && result.Response != "data" {
			return compiledRoute{}, errors.New("response must be envelope or data")
		}
		return result, nil
	}
	var names []string
	for name := range config.Groups {
		names = append(names, name)
	}
	// A world has no default destination. Compile the game catalog once,
	// then select the origin by the incoming Host for each request.
	if len(config.Worlds) > 0 {
		if _, explicit := config.Groups["game"]; !explicit {
			names = append(names, "game")
		}
	}
	sort.Strings(names)
	for _, name := range names {
		group := config.Groups[name]
		var template *compiledRoute
		if name == "game" && len(config.Worlds) > 0 {
			if group.Backend != "" {
				return nil, errors.New("game destinations belong in worlds")
			}
			template = &compiledRoute{Game: true, Protected: true, Response: "envelope"}
		} else if name == "game" && !strings.HasPrefix(config.Backends[group.Backend], "http://") {
			// Only the isolated HTTP demo and guest lab use a fixed mock.
			return nil, errors.New("configure the game catalog through worlds")
		} else if _, ok := config.Backends[group.Backend]; !ok {
			return nil, errors.New("group references undefined backend")
		}
		paths := group.Paths
		if paths == nil {
			var ok bool
			paths, ok = routecatalog.Paths(name)
			if !ok {
				return nil, errors.New("unknown catalog group; supply explicit paths")
			}
		}
		if len(paths) == 0 {
			return nil, errors.New("empty route group")
		}
		for _, path := range paths {
			if _, exists := out[path]; exists {
				return nil, errors.New("route belongs to multiple configured groups")
			}
			route, err := resolve(Route{Path: path, Backend: group.Backend, Response: group.Response}, template)
			if err != nil {
				return nil, err
			}
			out[path] = route
		}
	}
	explicit := map[string]bool{}
	for _, route := range config.Routes {
		if explicit[route.Path] {
			return nil, errors.New("duplicate explicit route")
		}
		explicit[route.Path] = true
		var prior *compiledRoute
		if value, ok := out[route.Path]; ok {
			prior = &value
		}
		if prior != nil && prior.Game && (route.Backend != "" || route.Upstream != "") {
			return nil, errors.New("world routes cannot override destinations")
		}
		compiled, err := resolve(route, prior)
		if err != nil {
			return nil, err
		}
		out[route.Path] = compiled
	}
	return out, nil
}
