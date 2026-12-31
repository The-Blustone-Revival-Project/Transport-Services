// SPDX-License-Identifier: GPL-3.0-only
package adapter

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

type discoveryProbeCache struct {
	mu      sync.Mutex
	expires time.Time
	healthy bool
}

// Front Door HEADs become GETs at the gateway. Only share the health
// verdict within this adapter. Player POSTs never take this lock.
func (h *Handler) discoveryProbe(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if r.URL.RawQuery != "" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if !h.discoveryHealthy() {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"status":"unavailable"}`))
		return
	}
	_, _ = w.Write([]byte(`{"status":"ok"}`))
}

func (h *Handler) discoveryHealthy() bool {
	c := &h.probe
	c.mu.Lock()
	defer c.mu.Unlock()
	if !time.Now().Before(c.expires) {
		// A disconnected probe must not cancel the check for other edges.
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		c.healthy = h.checkDiscovery(ctx)
		c.expires = time.Now().Add(15 * time.Second)
	}
	return c.healthy
}

// Verify both dependencies without forwarding caller metadata.
func (h *Handler) checkDiscovery(ctx context.Context) bool {
	route, ok := h.routes["/launcher/GetBaseInfo"]
	if !ok || route.Protected || route.Response != "envelope" {
		return false
	}
	if h.sessions.Ping(ctx) != nil {
		return false
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, route.Upstream, strings.NewReader("app_code=_SR&res_ver=0&lang=en"))
	if err != nil {
		return false
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Accept", "application/json")
	// Only this synthetic POST carries the marker. Client version zero is legitimate.
	request.Header.Set("X-Blustone-Discovery-Probe", "1")
	client := h.client
	if specific := h.backendClients[route.Backend]; specific != nil {
		client = specific
	}
	response, err := client.Do(request)
	if err != nil {
		return false
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return false
	}
	limit := min(h.responseLimit, 1<<20)
	body, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil || int64(len(body)) > limit {
		return false
	}
	var envelope struct {
		Code int `json:"result_code"`
		Data struct {
			PVURL           string `json:"pv_url"`
			ResourceVersion *int64 `json:"res_ver"`
		} `json:"ret_data"`
	}
	if json.Unmarshal(body, &envelope) != nil || (envelope.Code != 1 && envelope.Code != 1002) || envelope.Data.ResourceVersion == nil || *envelope.Data.ResourceVersion < 0 {
		return false
	}
	u, err := url.Parse(envelope.Data.PVURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil {
		return false
	}
	return true
}
