// SPDX-License-Identifier: GPL-3.0-only
package adapter

import (
	"errors"
	"net"
	"strconv"
	"strings"
)

type destination struct {
	backend, origin, scope string
}

func validHost(host string) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
	}
	return true
}

// Host selects a preconfigured origin only. Authentication and world membership
// are checked independently by Transport and PV. Never use forwarded headers here.
func (h *Handler) configureHosts(c Config) error {
	if len(c.Worlds)+len(c.PlatformHosts) > 0 {
		h.hosts = map[string]destination{}
	}
	for _, host := range c.PlatformHosts {
		if _, exists := h.hosts[host]; exists || !validHost(host) {
			return errors.New("invalid platform host")
		}
		h.hosts[host] = destination{}
	}
	worlds := map[string]int32{}
	for host, w := range c.Worlds {
		tls := c.BackendTLS[w.Backend]
		if _, exists := h.hosts[host]; exists || !validHost(host) || w.ID <= 0 || tls.CertFile == "" || tls.PlatformLogin {
			return errors.New("world requires a distinct hostname, positive ID and dedicated mTLS backend")
		}
		if prior := worlds[w.Backend]; prior != 0 && prior != w.ID {
			return errors.New("world backend has conflicting IDs")
		}
		worlds[w.Backend] = w.ID
		h.hosts[host] = destination{w.Backend, strings.TrimRight(c.Backends[w.Backend], "/"), "world:" + strconv.Itoa(int(w.ID))}
	}
	for path, route := range h.routes {
		if route.Game {
			if !route.Protected || path == "/v2/account/Login" || path == "/v2/account/RegisterGuest" {
				return errors.New("invalid game group path")
			}
			continue
		}
		if path != "/v2/account/Login" && path != "/v2/account/RegisterGuest" && !(path == "/pv_account/get_token" && c.WebHost != "") {
			continue
		}
		if !c.BackendTLS[route.Backend].PlatformLogin && (len(c.Worlds) > 0 || strings.HasPrefix(route.Upstream, "https://")) {
			return errors.New("account login requires the platform_login mTLS backend")
		}
		if c.BackendTLS[route.Backend].PlatformLogin {
			route.Scope = "platform"
			h.routes[path] = route
		}
	}
	return nil
}

func (h *Handler) destination(host string) (destination, bool) {
	if h.hosts == nil {
		return destination{}, true
	}
	if name, port, err := net.SplitHostPort(host); err == nil {
		if _, e := strconv.ParseUint(port, 10, 16); e != nil {
			return destination{}, false
		}
		host = name
	}
	d, ok := h.hosts[strings.ToLower(host)]
	return d, ok
}

func (h *Handler) routeFor(d destination, path string) (compiledRoute, bool) {
	r, ok := h.routes[path]
	if !ok || !r.Game {
		return r, ok
	}
	if d.scope == "" {
		return compiledRoute{}, false
	}
	r.Upstream = d.origin + path
	r.Backend = d.backend
	r.Scope = d.scope
	r.ReplayScope = d.scope + "|" + r.ReplayScope
	return r, true
}
