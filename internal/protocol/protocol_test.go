// SPDX-License-Identifier: GPL-3.0-only

package protocol

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"crypto/ecdh"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"testing"
)

func TestIndependentVectors(t *testing.T) {
	data, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v map[string]string
	if err = json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	key, _ := hex.DecodeString(v["key_hex"])
	expected, _ := hex.DecodeString(v["ciphertext_hex"])
	cipher, err := Encrypt(key, []byte(v["plaintext"]))
	if err != nil || !bytes.Equal(cipher, expected) {
		t.Fatal("AES-CBC independent vector mismatch")
	}
	if Sign(key, []byte(v["plaintext"])) != v["signature"] {
		t.Fatal("HMAC independent vector mismatch")
	}
	clear, err := Open(key, expected, v["signature"])
	if err != nil || string(clear) != v["plaintext"] {
		t.Fatal("independent decode mismatch")
	}
	for i := range expected {
		bad := append([]byte{}, expected...)
		bad[i] ^= 1
		if _, err := Open(key, bad, v["signature"]); err == nil {
			t.Fatalf("accepted corruption at %d", i)
		}
	}
	if _, err = Open(key, expected, "bad"); err == nil {
		t.Fatal("accepted malformed signature")
	}
	if _, err = Open(key, expected[:len(expected)-1], v["signature"]); err == nil {
		t.Fatal("accepted truncated block")
	}
	// Independent P-384 fixed scalars also check the client's DER prefix.
	wire, _ := base64.RawURLEncoding.DecodeString(v["p384_public_1_base64url"])
	if len(wire) != 120 || !bytes.Equal(wire[:24], prefix) {
		t.Fatal("DER prefix mismatch")
	}
	two := make([]byte, 48)
	two[47] = 2
	private, err := ecdh.P384().NewPrivateKey(two)
	if err != nil {
		t.Fatal(err)
	}
	peer, err := ecdh.P384().NewPublicKey(append([]byte{4}, wire[24:]...))
	if err != nil {
		t.Fatal(err)
	}
	shared, err := private.ECDH(peer)
	if err != nil {
		t.Fatal(err)
	}
	derived := sha512.Sum384(shared)
	if hex.EncodeToString(derived[:]) != v["p384_derived_hex"] {
		t.Fatal("key derivation vector mismatch")
	}
	body, key, err := Exchange(v["p384_public_1_base64url"])
	if err != nil || len(body) != 120 || len(key) != 48 {
		t.Fatal("exchange failed")
	}
	one := make([]byte, 48)
	one[47] = 1
	client, _ := ecdh.P384().NewPrivateKey(one)
	server, err := ecdh.P384().NewPublicKey(append([]byte{4}, body[24:]...))
	if err != nil {
		t.Fatal(err)
	}
	shared, err = client.ECDH(server)
	if err != nil {
		t.Fatal(err)
	}
	derived = sha512.Sum384(shared)
	if !bytes.Equal(key, derived[:]) {
		t.Fatal("exchange agreement mismatch")
	}
	for _, bad := range []string{"", "a", base64.RawURLEncoding.EncodeToString(make([]byte, 120))} {
		if _, _, err := Exchange(bad); err == nil {
			t.Fatal("accepted invalid public key")
		}
	}
}

func TestResponseCompressionAndMACOrder(t *testing.T) {
	key := bytes.Repeat([]byte{7}, 48)
	original := []byte(`{"result_code":1,"ret_data":{"message":"synthetic"}}`)
	for _, encoding := range []string{"", "x-pv2-secure-v1", "x-pv2-secure-v2"} {
		t.Run(encoding, func(t *testing.T) {
			body, mac, err := ProtectResponse(key, original, encoding)
			if err != nil {
				t.Fatal(err)
			}
			encoded, err := Open(key, body, mac)
			if err != nil {
				t.Fatal(err)
			}
			var reader io.ReadCloser
			switch encoding {
			case "x-pv2-secure-v1":
				reader = flate.NewReader(bytes.NewReader(encoded))
			case "x-pv2-secure-v2":
				reader, err = gzip.NewReader(bytes.NewReader(encoded))
			default:
				reader = io.NopCloser(bytes.NewReader(encoded))
			}
			if err != nil {
				t.Fatal(err)
			}
			defer reader.Close()
			decoded, err := io.ReadAll(reader)
			if err != nil || !bytes.Equal(decoded, original) {
				t.Fatal("response decode mismatch")
			}
			if encoding != "" && Verify(key, original, mac) {
				t.Fatal("MAC incorrectly covers decompressed body")
			}
		})
	}
}

func FuzzOpen(f *testing.F) {
	f.Add([]byte{1, 2, 3}, "bad")
	f.Fuzz(func(t *testing.T, b []byte, signature string) { _, _ = Open(make([]byte, 48), b, signature) })
}
