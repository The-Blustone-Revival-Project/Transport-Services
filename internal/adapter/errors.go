// SPDX-License-Identifier: GPL-3.0-only

package adapter

import (
	"blustone-transport/internal/session"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
)

// These values are recognized by the recovered client result lookup.
const (
	resultInvalidParam  = 2  // PV_INVALID_PARAM
	resultTimeout       = 6  // PV_TIMEOUT
	resultServerFailure = 14 // PV_HTTP_STATUS_5XX
	resultCannotConnect = 25 // PV_CANNOT_CONNECT_SERVER
)

func failureEnvelope(code int) []byte {
	body, _ := json.Marshal(struct {
		Code int `json:"result_code"`
		Data any `json:"ret_data"`
	}{Code: code})
	return body
}

func classifyBackendError(err error) int {
	var timed net.Error
	if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &timed) && timed.Timeout()) {
		return resultTimeout
	}
	var operation *net.OpError
	if errors.As(err, &operation) && operation.Op == "dial" {
		return resultCannotConnect
	}
	var dns *net.DNSError
	if errors.As(err, &dns) {
		return resultCannotConnect
	}
	return resultServerFailure
}

func (h *Handler) backendFailure(w http.ResponseWriter, r *http.Request, ctx session.Context, protected bool, code int) {
	// A 5xx HTTP status is classified as 14 before the client reads result_code.
	// HTTP 200 allows the signed application envelope to carry 6, 25 or 14.
	h.respond(w, r, ctx, protected, http.StatusOK, failureEnvelope(code))
}
