// SPDX-License-Identifier: GPL-3.0-only
package session

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
)

// Alias and Device are digests, never the credentials from the URL or cookie.
// Registration uses the native token only over the private session API.
type WebGrant struct {
	Alias    string
	Device   string
	Native   string
	Lifetime int
	Open     bool
}
type WebService interface {
	Web(context.Context, WebGrant) (int64, error)
}

func WebDigest(value string) string {
	h := sha256.Sum256([]byte(value))
	return base64.RawURLEncoding.EncodeToString(h[:])
}
