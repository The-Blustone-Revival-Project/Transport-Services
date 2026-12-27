// SPDX-License-Identifier: GPL-3.0-only
package protocol

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
)

var chatPrefix = []byte{'P', 'V', 0x13, 0}

// The native chat digest checks the plaintext. It is not the HTTP MAC
// and does not authenticate the initial WebSocket upgrade.
func OpenChat(key, packet []byte) ([]byte, error) {
	if len(packet) < 52 || !bytes.HasPrefix(packet, chatPrefix) {
		return nil, ErrInvalid
	}
	n := len(packet) - sha256.Size
	return openVerified(key, packet[4:n], func(b []byte) bool { d := sha256.Sum256(b); return subtle.ConstantTimeCompare(d[:], packet[n:]) == 1 })
}
func SealChat(key, b []byte) ([]byte, error) {
	data, e := Encrypt(key, b)
	if e != nil {
		return nil, e
	}
	d := sha256.Sum256(b)
	packet := append([]byte{}, chatPrefix...)
	return append(append(packet, data...), d[:]...), nil
}
