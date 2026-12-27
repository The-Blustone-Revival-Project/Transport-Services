// SPDX-License-Identifier: GPL-3.0-only
package main

import (
	wire "blustone-transport/internal/chatwire"
	"context"
	"encoding/json"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/types/known/wrapperspb"
	"sync"
	"time"
)

type client struct {
	reconnect chan struct{}
	grant     wire.Event
	conn      chan []byte
	done      context.CancelFunc
	ready     bool
}
type bridge struct {
	sync.Mutex
	clients  map[string]*client
	reset    context.CancelFunc
	outbound chan wire.Event
	cfg      config
}

func (b *bridge) submit(e wire.Event) bool {
	if b.outbound == nil {
		return false
	}
	select {
	case b.outbound <- e:
		return true
	default:
		return false
	}
}
func (b *bridge) remove(id string) {
	b.Lock()
	defer b.Unlock()
	delete(b.clients, id)
	if !b.submit(wire.Event{Op: "close", Socket: id}) && b.reset != nil {
		b.reset()
	}
}
func (b *bridge) deliver(e wire.Event) { b.deliverFrom(e, nil) }
func (b *bridge) deliverFrom(e wire.Event, source chan wire.Event) {
	b.Lock()
	defer b.Unlock()
	if source != nil && source != b.outbound {
		return
	}
	c := b.clients[e.Socket]
	if c == nil {
		return
	}
	switch e.Op {
	case "ready":
		c.ready = true
	case "expelled":
		// Drain the final refresh packet before shutting down this guild socket.
		select {
		case c.conn <- nil:
		default:
			c.done()
		}
	case "close":
		c.done()
	case "frame":
		if !c.ready || !time.Now().Before(c.grant.User.Until) || !json.Valid(e.Body) {
			c.done()
			return
		}
		select {
		case c.conn <- e.Body:
		default:
			c.done()
		}
	}
}

// Rebuild only subscriptions on reconnect. Never replay application frames.
func (b *bridge) stream(parent context.Context, cc *grpc.ClientConn) {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	st, e := cc.NewStream(ctx, &grpc.StreamDesc{ServerStreams: true, ClientStreams: true}, wire.Method)
	if e != nil {
		return
	}
	lease := wire.Pack(wire.Event{Op: "lease"})
	if st.SendMsg(lease) != nil {
		return
	}
	var msg wrapperspb.BytesValue
	timer := time.AfterFunc(time.Duration(b.cfg.RenewSeconds)*time.Second, cancel)
	if st.RecvMsg(&msg) != nil {
		return
	}
	first, e := wire.Unpack(&msg)
	var leaseSeconds int
	if e != nil || first.Op != "lease" || json.Unmarshal(first.Body, &leaseSeconds) != nil || leaseSeconds <= b.cfg.RenewSeconds {
		return
	}
	timer.Stop()
	out := make(chan wire.Event, b.cfg.Buffer)
	b.Lock()
	b.outbound = out
	b.reset = cancel
	// Ask each surviving socket to reauthorize before registering it again.
	for _, c := range b.clients {
		if time.Now().Before(c.grant.User.Until) {
			select {
			case c.reconnect <- struct{}{}:
			default:
			}
		} else {
			c.done()
		}
	}
	b.Unlock()
	defer func() {
		b.Lock()
		b.outbound = nil
		b.reset = nil
		for _, c := range b.clients {
			c.ready = false
		}
		b.Unlock()
	}()
	replies := make(chan struct{}, 1)
	go func() {
		defer cancel()
		for {
			var m wrapperspb.BytesValue
			if st.RecvMsg(&m) != nil || ctx.Err() != nil {
				return
			}
			e, err := wire.Unpack(&m)
			if err != nil {
				return
			}
			if e.Op == "lease" {
				select {
				case replies <- struct{}{}:
				default:
				}
			} else {
				b.deliverFrom(e, out)
			}
		}
	}()
	period := time.Duration(b.cfg.RenewSeconds) * time.Second
	ticker := time.NewTicker(period)
	defer ticker.Stop()
	watchdog := time.AfterFunc(2*period, cancel)
	defer watchdog.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-replies:
			watchdog.Reset(2 * period)
		case <-ticker.C:
			if st.SendMsg(lease) != nil {
				return
			}
		case e := <-out:
			if st.SendMsg(wire.Pack(e)) != nil {
				return
			}
		}
	}
}
func (b *bridge) run(ctx context.Context, cc *grpc.ClientConn) {
	for ctx.Err() == nil {
		b.stream(ctx, cc)
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
		}
	}
}
