// SPDX-License-Identifier: GPL-3.0-only

package adapter

import (
	"blustone-transport/internal/protocol"
	"blustone-transport/internal/storage"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestAggregateRateAcrossAdaptersRoutesAndRecovery(t *testing.T) {
	s, err := storage.Open(filepath.Join(t.TempDir(), "sessions.db"), bytes.Repeat([]byte{64}, 32), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	_ = s.ConfigureRate(true, 2, time.Minute, 26)
	key := bytes.Repeat([]byte{65}, 48)
	c, err := s.Create(context.Background(), key)
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	transport := testTransport(func(*http.Request) (*http.Response, error) {
		calls.Add(1)
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"result_code":1,"ret_data":{}}`))}, nil
	})
	config := Config{Routes: []Route{{Path: "/one", Upstream: "http://synthetic.invalid/one"}, {Path: "/two", Upstream: "http://synthetic.invalid/two"}}}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	a, err := New(config, s, log, transport)
	if err != nil {
		t.Fatal(err)
	}
	b, err := New(config, s, log, transport)
	if err != nil {
		t.Fatal(err)
	}
	for i, expected := range []int{1, 1, 26, 3} {
		if i == 3 {
			if err = s.Invalidate(context.Background(), c.Token); err != nil {
				t.Fatal(err)
			}
		}
		plain := []byte("x=1")
		cipher, err := protocol.Encrypt(key, plain)
		if err != nil {
			t.Fatal(err)
		}
		path := "/one"
		h := a
		if i%2 == 1 {
			path = "/two"
			h = b
		}
		r := httptest.NewRequest("POST", path, bytes.NewReader(cipher))
		r.Header.Set("Content-Type", "application/octet-stream")
		r.Header.Set("PV-AccessToken", c.Token)
		r.Header.Set("PV-Signature", protocol.Sign(key, plain))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		body, err := protocol.Open(key, w.Body.Bytes(), w.Header().Get("PV-Signature"))
		if err != nil || w.Code != 200 {
			t.Fatal("rate/recovery response not protected", err)
		}
		var envelope struct {
			Code int `json:"result_code"`
		}
		if json.Unmarshal(body, &envelope) != nil || envelope.Code != expected {
			t.Fatal("wrong rate result", envelope.Code)
		}
	}
	if calls.Load() != 2 {
		t.Fatal("limited request reached backend")
	}
}
