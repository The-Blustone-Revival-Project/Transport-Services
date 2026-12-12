// SPDX-License-Identifier: GPL-3.0-only

// smoke-client is a synthetic protocol peer for the two-adapter Docker demo.
// It prints outcomes only, never the negotiated keys or access token.
package main

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sync"
	"time"

	"blustone-transport/internal/protocol"
)

func run(a, b string) error {
	client := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	private, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	der, err := x509.MarshalPKIXPublicKey(private.PublicKey())
	if err != nil {
		return err
	}
	response, err := client.PostForm(a+"/shared_secret/Exchange", url.Values{"publicKey": {base64.RawURLEncoding.EncodeToString(der)}})
	if err != nil {
		return errors.New("exchange connection failed")
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 121))
	response.Body.Close()
	if err != nil || response.StatusCode != 200 || len(body) != 120 {
		return errors.New("exchange response invalid")
	}
	if _, err = x509.ParsePKIXPublicKey(body); err != nil {
		return errors.New("invalid exchange public key")
	}
	public, err := ecdh.P384().NewPublicKey(append([]byte{4}, body[24:]...))
	if err != nil {
		return err
	}
	shared, err := private.ECDH(public)
	if err != nil {
		return err
	}
	key := sha512.Sum384(shared)
	clear(shared)
	defer clear(key[:])
	token := response.Header.Get("PV-AccessToken")
	if len(token) != 43 || !protocol.Verify(key[:], body, response.Header.Get("PV-Signature")) {
		return errors.New("exchange signature invalid")
	}
	form := []byte("message=hello%20from%20shared%20session")
	request := func(origin string) error {
		ciphertext, e := protocol.Encrypt(key[:], form)
		if e != nil {
			return e
		}
		r, e := http.NewRequest("POST", origin+"/demo/echo", bytes.NewReader(ciphertext))
		if e != nil {
			return e
		}
		r.Header.Set("Content-Type", "application/octet-stream")
		r.Header.Set("PV-AccessToken", token)
		r.Header.Set("PV-Signature", protocol.Sign(key[:], form))
		r.Header.Set("Accept-Encoding", "x-pv2-secure-v1, x-pv2-secure-v2")
		resp, e := client.Do(r)
		if e != nil {
			return errors.New("protected request connection failed")
		}
		defer resp.Body.Close()
		ciphertext, e = io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if e != nil || resp.StatusCode != 200 {
			return errors.New("protected request rejected")
		}
		encoded, e := protocol.Open(key[:], ciphertext, resp.Header.Get("PV-Signature"))
		if e != nil {
			return errors.New("response signature invalid")
		}
		var reader io.ReadCloser
		switch resp.Header.Get("Content-Encoding") {
		case "x-pv2-secure-v1":
			reader = flate.NewReader(bytes.NewReader(encoded))
		case "x-pv2-secure-v2":
			reader, e = gzip.NewReader(bytes.NewReader(encoded))
		default:
			reader = io.NopCloser(bytes.NewReader(encoded))
		}
		if e != nil {
			return e
		}
		defer reader.Close()
		decoded, e := io.ReadAll(io.LimitReader(reader, 1<<20))
		if e != nil {
			return e
		}
		var out struct {
			Code int `json:"result_code"`
			Data struct {
				Message string `json:"message"`
			} `json:"ret_data"`
		}
		if json.Unmarshal(decoded, &out) != nil || out.Code != 1 || out.Data.Message != "hello from shared session" {
			return errors.New("unexpected synthetic response")
		}
		return nil
	}
	if err = request(b); err != nil {
		return err
	}
	var wg sync.WaitGroup
	errs := make(chan error, 12)
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			origin := a
			if i%2 == 0 {
				origin = b
			}
			errs <- request(origin)
		}(i)
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		if e != nil {
			return e
		}
	}
	fmt.Println("PASS: exchange through A; protected request through B; 12 concurrent requests shared across both adapters.")
	return nil
}

func main() {
	a := flag.String("a", "http://localhost:8081", "adapter A origin")
	b := flag.String("b", "http://localhost:8082", "adapter B origin")
	flag.Parse()
	if err := run(*a, *b); err != nil {
		fmt.Fprintln(os.Stderr, "Smoke test failed:", err)
		os.Exit(1)
	}
}
