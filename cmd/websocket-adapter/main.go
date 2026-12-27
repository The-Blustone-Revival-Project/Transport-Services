// SPDX-License-Identifier: GPL-3.0-only
// websocket-adapter terminates native sockets. Only validated context and
// decoded application frames cross the private stream to Game Chat.
package main

import (
	wire "blustone-transport/internal/chatwire"
	"blustone-transport/internal/protocol"
	"blustone-transport/internal/secure"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/gorilla/websocket"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"time"
)

type config struct {
	Listen, Metrics, Cert, Key, CA, PublicCert, PublicKey, Session, PV, Backend, Monitor string
	AllowStockWS                                                                         bool
	IsolatedLab                                                                          bool
	Hosts                                                                                map[string]int32
	Buffer, RenewSeconds, RecoverySeconds, MaxSockets, IdleSeconds                       int
}
type adapter struct {
	*bridge
	api                                        *http.Client
	slots                                      chan struct{}
	pongs, latency, frames, rejected, accepted atomic.Int64
}

func (a *adapter) post(ctx context.Context, url string, body, out any) error {
	raw, _ := json.Marshal(body)
	req, e := http.NewRequestWithContext(ctx, "POST", url, bytes.NewReader(raw))
	if e != nil {
		return e
	}
	req.Header.Set("Content-Type", "application/json")
	res, e := a.api.Do(req)
	if e != nil {
		return e
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return errors.New("authorization refused")
	}
	return json.NewDecoder(io.LimitReader(res.Body, 128<<10)).Decode(out)
}
func (a *adapter) resolve(ctx context.Context, world int32, token, ref string) (wire.Identity, string, error) {
	var grant struct {
		wire.Identity
		Reference string
	}
	err := a.post(ctx, a.cfg.PV+"/internal/accounts/v1/resolve-chat-context", map[string]any{"world": world, "token": token, "reference": ref}, &grant)
	if err != nil || grant.World != world || grant.PVID == 0 || grant.Reference == "" || !grant.Until.After(time.Now()) {
		return wire.Identity{}, "", errors.New("invalid grant")
	}
	return grant.Identity, grant.Reference, nil
}
func (a *adapter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	select {
	case a.slots <- struct{}{}:
		defer func() { <-a.slots }()
	default:
		w.WriteHeader(503)
		return
	}
	host := strings.ToLower(r.Host)
	if name, _, err := net.SplitHostPort(host); err == nil {
		host = name
	}
	world := a.cfg.Hosts[host]
	module := strings.TrimPrefix(r.URL.Path, "/")
	tokens := r.Header.Values("X-PV-AccessToken")
	if world <= 0 || r.Method != "GET" || r.URL.ForceQuery || r.URL.RawQuery != "" || r.URL.RawPath != "" || (module != "social" && module != "guild" && module != "whole") || len(tokens) != 1 || len(tokens[0]) != 43 || !websocket.IsWebSocketUpgrade(r) || r.Header.Get("Origin") != "" {
		w.WriteHeader(403)
		return
	}
	if r.TLS == nil && !a.cfg.AllowStockWS {
		ip, _, _ := net.SplitHostPort(r.RemoteAddr)
		if !a.cfg.IsolatedLab || !net.ParseIP(ip).IsLoopback() {
			w.WriteHeader(403)
			return
		}
	}
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	u, ref, e := a.resolve(ctx, world, tokens[0], "")
	var key struct{ Key []byte }
	if e != nil || a.post(ctx, a.cfg.Session+"/v1/sessions/chat-key", map[string]string{"token": tokens[0]}, &key) != nil || len(key.Key) != protocol.KeySize {
		a.rejected.Add(1)
		w.WriteHeader(403)
		return
	}
	defer clear(key.Key)
	r.Header.Del("X-PV-AccessToken")
	upgrade := websocket.Upgrader{HandshakeTimeout: 4 * time.Second}
	ws, e := upgrade.Upgrade(w, r, nil)
	if e != nil {
		return
	}
	defer ws.Close()
	a.accepted.Add(1)
	id := rand.Text()
	event := wire.Event{Op: "open", Socket: id, User: u, Module: module}
	c := &client{reconnect: make(chan struct{}, 1), grant: event, conn: make(chan []byte, 32), done: cancel}
	a.Lock()
	a.clients[id] = c
	sent := a.submit(event)
	a.Unlock()
	defer a.remove(id)
	if !sent {
		return
	}
	ws.SetReadLimit(16384)
	idle := time.Duration(a.cfg.IdleSeconds) * time.Second
	ws.SetReadDeadline(time.Now().Add(idle))
	ws.SetPingHandler(func(payload string) error {
		start := time.Now()
		e := ws.WriteControl(websocket.PongMessage, []byte(payload), start.Add(time.Second))
		a.pongs.Add(1)
		a.latency.Add(time.Since(start).Microseconds())
		ws.SetReadDeadline(time.Now().Add(idle))
		return e
	})
	// Only the reader handles pings. Application writers and renewals cannot
	// hold it up while waiting on PV or a stalled private service.
	readKey := bytes.Clone(key.Key)
	go func() {
		defer clear(readKey)
		defer cancel()
		for {
			kind, b, err := ws.ReadMessage()
			if err != nil || kind != websocket.BinaryMessage {
				return
			}
			ws.SetReadDeadline(time.Now().Add(idle))
			data, err := protocol.OpenChat(readKey, b)
			if err != nil || !json.Valid(data) {
				return
			}
			a.Lock()
			ready := c.ready && time.Now().Before(c.grant.User.Until)
			ok := ready && a.submit(wire.Event{Op: "frame", Socket: id, Body: data})
			a.Unlock()
			if !ok {
				return
			}
			a.frames.Add(1)
		}
	}()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	var unavailable time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-c.reconnect:
			next, nextRef, err := a.resolve(ctx, world, "", ref)
			if err != nil || next.Generation != u.Generation || next.PVID != u.PVID || next.LoginID != u.LoginID || next.SocketID != u.SocketID {
				return
			}
			u, ref = next, nextRef
			a.Lock()
			c.grant.User = u
			ok := a.submit(c.grant)
			a.Unlock()
			if !ok {
				return
			}
		case <-tick.C:
			now := time.Now()
			if !now.Before(u.Until) {
				return
			}
			a.Lock()
			ready := c.ready
			a.Unlock()
			if !ready {
				if unavailable.IsZero() {
					unavailable = now
				}
				if now.Sub(unavailable) >= time.Duration(a.cfg.RecoverySeconds)*time.Second {
					return
				}
			} else {
				unavailable = time.Time{}
			}
			if ready && u.Until.Sub(now) < 15*time.Second {
				next, nextRef, err := a.resolve(ctx, world, "", ref)
				if err != nil || next.Generation != u.Generation || next.PVID != u.PVID || next.LoginID != u.LoginID || next.SocketID != u.SocketID || !next.Until.After(u.Until) {
					return
				}
				u, ref = next, nextRef
				a.Lock()
				c.grant.User = u
				ok := a.submit(c.grant)
				a.Unlock()
				if !ok {
					return
				}
			}
		case frame := <-c.conn:
			if frame == nil || ctx.Err() != nil {
				return
			}
			if !time.Now().Before(u.Until) {
				return
			}
			encrypted, err := protocol.SealChat(key.Key, frame)
			if err != nil {
				return
			}
			ws.SetWriteDeadline(time.Now().Add(time.Second))
			if ws.WriteMessage(websocket.BinaryMessage, encrypted) != nil {
				return
			}
		}
	}
}
func main() {
	c := config{Buffer: 512, RenewSeconds: 15, RecoverySeconds: 60, IdleSeconds: 12, MaxSockets: 2048}
	f, e := os.Open(os.Getenv("CHAT_CONFIG"))
	if e != nil {
		log.Fatal(e)
	}
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	if dec.Decode(&c) != nil || len(c.Hosts) == 0 || c.MaxSockets <= 0 || c.Buffer <= 0 || c.RenewSeconds <= 0 || c.RecoverySeconds <= 0 || c.IdleSeconds < 5 || !strings.HasPrefix(c.Session, "https://") || !strings.HasPrefix(c.PV, "https://") {
		log.Fatal("invalid adapter configuration")
	}
	tc, e := secure.Client(c.Cert, c.Key, c.CA)
	if e != nil {
		log.Fatal(e)
	}
	conn, e := grpc.NewClient(c.Backend, grpc.WithTransportCredentials(credentials.NewTLS(tc.Clone())))
	if e != nil {
		log.Fatal(e)
	}
	a := &adapter{bridge: &bridge{cfg: c, clients: map[string]*client{}}, slots: make(chan struct{}, c.MaxSockets), api: &http.Client{Timeout: 4 * time.Second, Transport: &http.Transport{TLSClientConfig: tc}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	go a.run(context.Background(), conn)
	go func() {
		for range time.Tick(time.Minute) {
			a.Lock()
			sockets := len(a.clients)
			connected := a.outbound != nil
			a.Unlock()
			log.Printf("chat_adapter_summary sockets=%d connected=%t accepted=%d denied=%d", sockets, connected, a.accepted.Load(), a.rejected.Load())
		}
	}()
	metrics := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 || len(r.TLS.PeerCertificates[0].URIs) != 1 || r.TLS.PeerCertificates[0].URIs[0].String() != c.Monitor {
			w.WriteHeader(403)
			return
		}
		a.Lock()
		ready := a.outbound != nil
		n := len(a.clients)
		a.Unlock()
		if r.URL.Path == "/readyz" {
			if !ready {
				w.WriteHeader(503)
			}
			return
		}
		fmt.Fprintf(w, "chat_adapter_sockets %d\nchat_adapter_pongs_total %d\nchat_adapter_pong_microseconds_total %d\nchat_adapter_frames_total %d\nchat_adapter_authorized_total %d\nchat_adapter_rejected_total %d\n", n, a.pongs.Load(), a.latency.Load(), a.frames.Load(), a.accepted.Load(), a.rejected.Load())
	})
	mt, e := secure.Server(c.Cert, c.Key, c.CA)
	if e != nil {
		log.Fatal(e)
	}
	go func() {
		log.Fatal((&http.Server{Addr: c.Metrics, Handler: metrics, TLSConfig: mt, ReadHeaderTimeout: 4 * time.Second}).ListenAndServeTLS("", ""))
	}()
	srv := &http.Server{Addr: c.Listen, Handler: a, ReadHeaderTimeout: 5 * time.Second, MaxHeaderBytes: 8192, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
	// The original Android client supports only ws. Keep the public
	// listener TLS-only unless the operator explicitly accepts token exposure.
	if c.AllowStockWS {
		if c.IsolatedLab || c.PublicCert != "" || c.PublicKey != "" {
			log.Fatal("stock WS requires a dedicated listener without lab or TLS options")
		}
		log.Print("stock ws enabled: handshake tokens travel in cleartext")
		log.Fatal(srv.ListenAndServe())
	}
	if c.IsolatedLab {
		host, _, _ := net.SplitHostPort(c.Listen)
		if !net.ParseIP(host).IsLoopback() {
			log.Fatal("lab listener must be loopback")
		}
		log.Fatal(srv.ListenAndServe())
	}
	log.Fatal(srv.ListenAndServeTLS(c.PublicCert, c.PublicKey))
}
