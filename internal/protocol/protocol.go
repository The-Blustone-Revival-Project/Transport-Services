// SPDX-License-Identifier: GPL-3.0-only

// Package protocol implements the analyzed PV client transport, independently
// of HTTP hosting and session storage. Legacy framing is a compatibility rule.
package protocol

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"errors"
)

const KeySize = 48

var ErrInvalid = errors.New("invalid protected message")
var prefix = []byte{0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22, 0x03, 0x62, 0x00, 0x04}

// Exchange accepts the client's unpadded Base64url P-384 SubjectPublicKeyInfo.
// Its response is the raw 120-byte public-key encoding, not Base64 or JSON.
func Exchange(publicKey string) (body, key []byte, err error) {
	wire, err := base64.RawURLEncoding.DecodeString(publicKey)
	if err != nil || len(wire) != 120 || !bytes.Equal(wire[:24], prefix) {
		return nil, nil, ErrInvalid
	}
	point := append([]byte{4}, wire[24:]...)
	peer, err := ecdh.P384().NewPublicKey(point)
	if err != nil {
		return nil, nil, ErrInvalid
	}
	private, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	shared, err := private.ECDH(peer)
	if err != nil {
		return nil, nil, ErrInvalid
	}
	derived := sha512.Sum384(shared)
	clear(shared)
	body = append(append([]byte{}, prefix...), private.PublicKey().Bytes()[1:]...)
	return body, derived[:], nil
}

func Sign(key, message []byte) string {
	mac := hmac.New(sha512.New384, key)
	_, _ = mac.Write(message)
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

func Verify(key, message []byte, signature string) bool {
	if len(key) != KeySize {
		return false
	}
	actual, err := base64.StdEncoding.DecodeString(signature)
	if err != nil || len(actual) != KeySize {
		return false
	}
	mac := hmac.New(sha512.New384, key)
	_, _ = mac.Write(message)
	return hmac.Equal(mac.Sum(nil), actual)
}

func Encrypt(key, plaintext []byte) ([]byte, error) {
	if len(key) != KeySize {
		return nil, ErrInvalid
	}
	block, err := aes.NewCipher(key[:32])
	if err != nil {
		return nil, err
	}
	padding := aes.BlockSize - len(plaintext)%aes.BlockSize
	out := make([]byte, len(plaintext)+padding)
	copy(out, plaintext)
	for i := len(plaintext); i < len(out); i++ {
		out[i] = byte(padding)
	}
	cipher.NewCBCEncrypter(block, key[32:]).CryptBlocks(out, out)
	return out, nil
}

// Open returns one generic error for padding and MAC failures. Callers must not
// dispatch, parse or return decrypted data before both checks have succeeded.
func Open(key, ciphertext []byte, signature string) ([]byte, error) {
	return openVerified(key, ciphertext, func(message []byte) bool { return Verify(key, message, signature) })
}

func openVerified(key, ciphertext []byte, verify func([]byte) bool) ([]byte, error) {
	if len(key) != KeySize || len(ciphertext) == 0 || len(ciphertext)%aes.BlockSize != 0 {
		return nil, ErrInvalid
	}
	block, err := aes.NewCipher(key[:32])
	if err != nil {
		return nil, ErrInvalid
	}
	out := append([]byte{}, ciphertext...)
	cipher.NewCBCDecrypter(block, key[32:]).CryptBlocks(out, out)
	padding := int(out[len(out)-1])
	valid := padding > 0 && padding <= aes.BlockSize && padding <= len(out)
	for i := 0; i < aes.BlockSize; i++ {
		if i < padding && out[len(out)-1-i] != byte(padding) {
			valid = false
		}
	}
	if !valid {
		clear(out)
		return nil, ErrInvalid
	}
	message := out[:len(out)-padding]
	if !verify(message) {
		clear(out)
		return nil, ErrInvalid
	}
	return message, nil
}

// ProtectResponse signs the compressed bytes, then encrypts them. The client
// verifies before decompression. Raw DEFLATE (v1) and gzip (v2) are supported.
// Bzip2 v3 is not emitted; the analyzed client also advertises v1 and v2.
func ProtectResponse(key, plaintext []byte, encoding string) (body []byte, signature string, err error) {
	var buf bytes.Buffer
	switch encoding {
	case "x-pv2-secure-v1":
		w, e := flate.NewWriter(&buf, flate.DefaultCompression)
		if e != nil {
			return nil, "", e
		}
		if _, e = w.Write(plaintext); e != nil {
			return nil, "", e
		}
		if e = w.Close(); e != nil {
			return nil, "", e
		}
	case "x-pv2-secure-v2":
		w := gzip.NewWriter(&buf)
		if _, e := w.Write(plaintext); e != nil {
			return nil, "", e
		}
		if e := w.Close(); e != nil {
			return nil, "", e
		}
	case "":
		_, _ = buf.Write(plaintext)
	default:
		return nil, "", ErrInvalid
	}
	encoded := buf.Bytes()
	body, err = Encrypt(key, encoded)
	return body, Sign(key, encoded), err
}
