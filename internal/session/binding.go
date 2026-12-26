// SPDX-License-Identifier: GPL-3.0-only
package session

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"
)

// Scope is supplied by trusted adapter configuration, never by the public form.
// Only the platform login adapter may obtain the family secret. A game adapter
// receives an opaque alias for the logical world regardless of backend address.
func ValidScope(scope string) bool {
	if scope == "platform" {
		return true
	}
	n, err := strconv.ParseInt(strings.TrimPrefix(scope, "world:"), 10, 32)
	return err == nil && n > 0 && scope == "world:"+strconv.FormatInt(n, 10)
}

func Binding(family []byte, scope string) string {
	if len(family) != 32 || !ValidScope(scope) {
		return ""
	}
	if scope == "platform" {
		return hex.EncodeToString(family)
	}
	mac := hmac.New(sha256.New, family)
	mac.Write([]byte("blustone/session/v2\x00" + scope))
	return hex.EncodeToString(mac.Sum(nil))
}
