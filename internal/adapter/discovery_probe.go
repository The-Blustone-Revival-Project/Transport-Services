// SPDX-License-Identifier: GPL-3.0-only
package adapter

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Front Door cannot POST a discovery probe. GET on the same path is a health
// contract: verify the session dependency and issue one bounded, credential-free
// synthetic discovery POST through the configured backend TLS client. Never
// forward caller metadata or return backend data/errors from this health mode.
func (h *Handler) discoveryProbe(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	fail := func() {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"status":"unavailable"}`))
	}
	if r.URL.RawQuery != "" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	route, ok := h.routes["/launcher/GetBaseInfo"]
	if !ok || route.Protected || route.Response != "envelope" {
		fail()
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if h.sessions.Ping(ctx) != nil {
		fail()
		return
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, route.Upstream, strings.NewReader("app_code=_SR&res_ver=0&lang=en"))
	if err != nil {
		fail()
		return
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
		fail()
		return
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		fail()
		return
	}
	limit := min(h.responseLimit, 1<<20)
	body, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil || int64(len(body)) > limit {
		fail()
		return
	}
	var envelope struct {
		Code int `json:"result_code"`
		Data struct {
			PVURL           string `json:"pv_url"`
			ResourceVersion *int64 `json:"res_ver"`
		} `json:"ret_data"`
	}
	if json.Unmarshal(body, &envelope) != nil || (envelope.Code != 1 && envelope.Code != 1002) || envelope.Data.ResourceVersion == nil || *envelope.Data.ResourceVersion < 0 {
		fail()
		return
	}
	u, err := url.Parse(envelope.Data.PVURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil {
		fail()
		return
	}
	_, _ = w.Write([]byte(`{"status":"ok"}`))
}
