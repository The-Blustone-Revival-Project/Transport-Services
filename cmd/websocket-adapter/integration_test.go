// SPDX-License-Identifier: GPL-3.0-only
package main

import (
	"blustone-transport/internal/devpki"
	"blustone-transport/internal/protocol"
	"blustone-transport/internal/secure"
	"blustone-transport/internal/sessionapi"
	"blustone-transport/internal/storage"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"github.com/gorilla/websocket"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Run with GAME_CHAT_TEST_BINARY pointing at a locally built Game Chat.
// All credentials, databases and listeners belong to this test.
func TestBackendStream(t *testing.T) {
	path := os.Getenv("GAME_CHAT_TEST_BINARY")
	if path == "" {
		t.Skip("set GAME_CHAT_TEST_BINARY")
	}
	dir := t.TempDir()
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	must(devpki.Generate(dir))
	file := func(name string) string { return filepath.Join(dir, name) }
	port := func() string {
		l, e := net.Listen("tcp", "127.0.0.1:0")
		must(e)
		defer l.Close()
		return l.Addr().String()
	}
	address := port()
	ca := file("ca.crt")
	raw, _ := json.Marshal(map[string]any{"Data": dir, "Cert": file("accounts.crt"), "Key": file("accounts.key"), "CA": ca, "Listen": address, "Private": port(), "Adapters": map[string][]int{"spiffe://blustone.local/adapter-a": {1}}, "Worlds": map[string]any{"1": map[string]int{"Capacity": 8, "Channels": 9999}}, "Queue": "https://127.0.0.1:1", "PV": "https://127.0.0.1:1", "PVIdentity": "pv", "Monitor": "monitor"})
	must(os.WriteFile(file("chat.json"), raw, 0600))
	proc := exec.Command(path)
	proc.Env = append(os.Environ(), "CHAT_CONFIG="+file("chat.json"))
	proc.Stdout = os.Stdout
	proc.Stderr = os.Stderr
	must(proc.Start())
	defer func() { proc.Process.Kill(); proc.Wait() }()
	ctx, stop := context.WithTimeout(context.Background(), 15*time.Second)
	defer stop()
	tc, e := secure.Client(file("adapter-a.crt"), file("adapter-a.key"), ca)
	must(e)
	cc, e := grpc.NewClient(address, grpc.WithTransportCredentials(credentials.NewTLS(tc.Clone())))
	must(e)
	defer cc.Close()
	db, e := storage.Open(file("sessions.db"), make([]byte, 32), time.Hour)
	must(e)
	defer db.Close()
	key := bytes.Repeat([]byte{9}, 48)
	v, e := db.Create(ctx, key)
	must(e)
	store := httptest.NewUnstartedServer(sessionapi.Handler(db, func() (sessionapi.Policy, error) {
		return sessionapi.Policy{"spiffe://blustone.local/adapter-a": {"chat-key"}, "spiffe://blustone.local/adapter-b": {"identify"}}, nil
	}, slog.New(slog.NewTextHandler(io.Discard, nil))))
	serverTLS, e := secure.Server(file("session-service.crt"), file("session-service.key"), ca)
	must(e)
	store.TLS = serverTLS
	store.StartTLS()
	defer store.Close()
	apiClient := func(tc *tls.Config) *http.Client {
		return &http.Client{Transport: &http.Transport{TLSClientConfig: tc}, Timeout: 3 * time.Second}
	}
	other, e := secure.Client(file("adapter-b.crt"), file("adapter-b.key"), ca)
	must(e)
	for _, test := range []struct {
		tls  *tls.Config
		op   string
		want int
	}{{tc, "identify", 403}, {tc, "lookup", 403}, {other, "chat-key", 403}, {other, "identify", 200}} {
		res, e := apiClient(test.tls).Post(store.URL+"/v1/sessions/"+test.op, "application/json", strings.NewReader(`{"token":"`+v.Token+`"}`))
		must(e)
		data, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if res.StatusCode != test.want || bytes.Contains(data, []byte(`"key"`)) {
			t.Fatal(test.op, res.StatusCode)
		}
	}
	pv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"World": 1, "PVID": 17, "Name": "River", "Reference": "ref", "Generation": 1, "LoginID": strings.Repeat("a", 64), "SocketID": strings.Repeat("b", 64), "Until": time.Now().Add(time.Minute)})
	}))
	pv.TLS = serverTLS.Clone()
	pv.StartTLS()
	defer pv.Close()
	cfg := config{Hosts: map[string]int32{"127.0.0.1": 1}, Session: store.URL, PV: pv.URL, IsolatedLab: true, IdleSeconds: 12, RecoverySeconds: 60, RenewSeconds: 2, Buffer: 16}
	a := &adapter{bridge: &bridge{cfg: cfg, clients: map[string]*client{}}, api: apiClient(tc), slots: make(chan struct{}, 2)}
	go a.run(ctx, cc)
	for {
		a.Lock()
		ok := a.outbound != nil
		a.Unlock()
		if ok {
			break
		}
		if ctx.Err() != nil {
			t.Fatal("stream unavailable")
		}
		time.Sleep(50 * time.Millisecond)
	}
	srv := httptest.NewServer(a)
	defer srv.Close()
	ws, _, e := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http")+"/social", http.Header{"X-PV-AccessToken": {v.Token}})
	must(e)
	defer ws.Close()
	ws.SetReadDeadline(time.Now().Add(4 * time.Second))
	receive := func() string {
		_, b, e := ws.ReadMessage()
		must(e)
		out, e := protocol.OpenChat(key, b)
		must(e)
		return string(out)
	}
	if !strings.Contains(receive(), `"command":1`) {
		t.Fatal("greeting")
	}
	b, e := protocol.SealChat(key, []byte(`{"command":10010,"tag":1,"payload":{"type":10002.0,"message":"bone"}}`))
	must(e)
	must(ws.WriteMessage(websocket.BinaryMessage, b))
	if !strings.Contains(receive(), "****") {
		t.Fatal("masking failed")
	}
}
