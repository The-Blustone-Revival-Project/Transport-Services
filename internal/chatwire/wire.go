// SPDX-License-Identifier: GPL-3.0-only
// Package wire defines the private, versioned JSON inside gRPC BytesValue.
// This file must match in the two independent builds. No session secrets here.
package wire

import (
	"encoding/json"
	"google.golang.org/protobuf/types/known/wrapperspb"
	"time"
)

const Method = "/blustone.chat.v1.Gateway/Connect"

type Identity struct {
	World                             int32
	PVID                              uint32
	Name, Language, LoginID, SocketID string
	Generation                        int64
	Until                             time.Time
	Blocks                            []uint32
}
type Event struct {
	Op     string
	Socket string
	Module string
	User   Identity
	Body   json.RawMessage
}

func Pack(e Event) *wrapperspb.BytesValue                  { b, _ := json.Marshal(e); return wrapperspb.Bytes(b) }
func Unpack(p *wrapperspb.BytesValue) (e Event, err error) { err = json.Unmarshal(p.Value, &e); return }
