// SPDX-License-Identifier: GPL-3.0-only
package main

import (
	wire "blustone-transport/internal/chatwire"
	"blustone-transport/internal/protocol"
	"bytes"
	"encoding/json"
	"github.com/gorilla/websocket"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestPingAndFrames(t *testing.T) {
	key := bytes.Repeat([]byte{8}, 48)
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/sessions/chat-key" {
			json.NewEncoder(w).Encode(map[string]any{"key": key})
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"World": 1, "PVID": 2, "Reference": "opaque", "Until": time.Now().Add(time.Minute)})
	}))
	defer api.Close()
	cfg := config{Hosts: map[string]int32{"127.0.0.1": 1}, Session: api.URL, PV: api.URL, IsolatedLab: true, IdleSeconds: 12, RecoverySeconds: 60}
	a := &adapter{bridge: &bridge{cfg: cfg, clients: map[string]*client{}, outbound: make(chan wire.Event, 1)}, api: api.Client(), slots: make(chan struct{}, 2)}
	srv := httptest.NewServer(a)
	defer srv.Close()
	ws, _, e := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http")+"/social", http.Header{"X-PV-AccessToken": {strings.Repeat("a", 43)}})
	if e != nil {
		t.Fatal(e)
	}
	defer ws.Close()
	pong := make(chan struct{}, 1)
	ws.SetPongHandler(func(text string) error {
		if text == "check" {
			pong <- struct{}{}
		}
		return nil
	})
	read := make(chan []byte, 1)
	go func() { _, b, _ := ws.ReadMessage(); read <- b }()
	// Keep backend output blocked through more than one heartbeat timeout.
	time.Sleep(4100 * time.Millisecond)
	if e = ws.WriteControl(websocket.PingMessage, []byte("check"), time.Now().Add(time.Second)); e != nil {
		t.Fatal(e)
	}
	select {
	case <-pong:
	case <-time.After(time.Second):
		t.Fatal("late pong")
	}
	open := <-a.outbound
	a.deliver(wire.Event{Op: "ready", Socket: open.Socket})
	b := []byte(`{"command":20000,"payload":{"channel":1}}`)
	frame, _ := protocol.SealChat(key, b)
	if e = ws.WriteMessage(websocket.BinaryMessage, frame); e != nil {
		t.Fatal(e)
	}
	select {
	case event := <-a.outbound:
		if !bytes.Equal(b, event.Body) {
			t.Fatal("bad request")
		}
		a.deliver(event)
	case <-time.After(time.Second):
		t.Fatal("no frame")
	}
	select {
	case data := <-read:
		plain, err := protocol.OpenChat(key, data)
		if err != nil || !bytes.Equal(plain, b) {
			t.Fatal("bad response")
		}
	case <-time.After(time.Second):
		t.Fatal("no response")
	}
	frame[len(frame)-1] ^= 1
	if _, e = protocol.OpenChat(key, frame); e == nil {
		t.Fatal("damaged frame accepted")
	}
	if _, e = protocol.OpenChat(key, b); e == nil {
		t.Fatal("plaintext accepted")
	}

}
