// SPDX-License-Identifier: GPL-3.0-only

package storage

import (
	"blustone-transport/internal/session"
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestReplayDurabilityExpiryAndSingleOwner(t *testing.T) {
	for _, durable := range []bool{true, false} {
		t.Run(map[bool]string{true: "sqlite", false: "memory"}[durable], func(t *testing.T) {
			ctx := context.Background()
			path := filepath.Join(t.TempDir(), "sessions.db")
			master := bytes.Repeat([]byte{42}, 32)
			s, err := Open(path, master, time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			if err = s.ConfigureReplay(durable, time.Minute, 1024); err != nil {
				t.Fatal(err)
			}
			now := time.Now().UTC().Truncate(time.Second)
			s.now = func() time.Time { return now }
			c, err := s.Create(ctx, bytes.Repeat([]byte{43}, 48))
			if err != nil {
				t.Fatal(err)
			}
			in := session.ReplayRequest{Token: c.Token, Fingerprint: strings.Repeat("a", 64), LeaseSeconds: 30}
			results := make(chan session.ReplayResult, 12)
			var wg sync.WaitGroup
			for i := 0; i < 12; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					r, e := s.BeginReplay(ctx, in)
					if e != nil {
						t.Error(e)
					}
					results <- r
				}()
			}
			wg.Wait()
			close(results)
			owners := 0
			var owner string
			for r := range results {
				if r.State == "owner" {
					owners++
					owner = r.Owner
				} else if r.State != "pending" {
					t.Fatal(r)
				}
			}
			if owners != 1 {
				t.Fatal("multiple dispatch owners", owners)
			}
			body := []byte(`{"result_code":2001,"ret_data":{"error":"synthetic business failure"}}`)
			if err = s.CompleteReplay(ctx, session.ReplayCompletion{Token: c.Token, Fingerprint: in.Fingerprint, Owner: owner, Body: body}); err != nil {
				t.Fatal(err)
			}
			cached, err := s.BeginReplay(ctx, in)
			if err != nil || cached.State != "completed" || !bytes.Equal(body, cached.Body) {
				t.Fatal("response not cached", cached.State, err)
			}
			var blob []byte
			if err = s.db.QueryRow("SELECT response FROM replays").Scan(&blob); err != nil {
				t.Fatal(err)
			}
			if durable && (len(blob) == 0 || bytes.Contains(blob, []byte("synthetic"))) {
				t.Fatal("response not encrypted at rest")
			}
			if !durable && len(blob) > 0 {
				t.Fatal("volatile response persisted")
			}
			s.Close()
			s, err = Open(path, master, time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			if err = s.ConfigureReplay(durable, time.Minute, 1024); err != nil {
				t.Fatal(err)
			}
			s.now = func() time.Time { return now }
			cached, err = s.BeginReplay(ctx, in)
			if err != nil {
				t.Fatal(err)
			}
			if durable && cached.State != "completed" {
				t.Fatal("durable completion lost")
			}
			if !durable && cached.State != "recovery" {
				t.Fatal("volatile loss redispatched")
			}
			if durable {
				now = now.Add(time.Minute)
				cached, err = s.BeginReplay(ctx, in)
				if err != nil || cached.State != "recovery" {
					t.Fatal("expired completion redispatched")
				}
			}
			contextState, err := s.Lookup(ctx, c.Token)
			if err != nil || !contextState.RecoveryRequired {
				t.Fatal("uncertainty did not invalidate session", err)
			}
		})
	}
}

func TestReplayPendingSurvivesRestartAndExpiresToRecovery(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "sessions.db")
	master := bytes.Repeat([]byte{44}, 32)
	s, err := Open(path, master, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	s.now = func() time.Time { return now }
	c, err := s.Create(ctx, bytes.Repeat([]byte{45}, 48))
	if err != nil {
		t.Fatal(err)
	}
	in := session.ReplayRequest{Token: c.Token, Fingerprint: strings.Repeat("b", 64), LeaseSeconds: 3}
	first, err := s.BeginReplay(ctx, in)
	if err != nil || first.State != "owner" {
		t.Fatal(err)
	}
	s.Close()
	s, err = Open(path, master, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.now = func() time.Time { return now }
	next, err := s.BeginReplay(ctx, in)
	if err != nil || next.State != "pending" {
		t.Fatal("pending marker lost", err)
	}
	now = now.Add(3 * time.Second)
	recovery, lookupErr := s.Lookup(ctx, c.Token)
	if lookupErr != nil || !recovery.RecoveryRequired {
		t.Fatal("expired pending dispatch did not invalidate ordinary lookup", lookupErr)
	}
	next, err = s.BeginReplay(ctx, in)
	if err != nil || next.State != "recovery" {
		t.Fatal("crash outcome redispatched", err)
	}
	if err = s.CompleteReplay(ctx, session.ReplayCompletion{Token: c.Token, Fingerprint: in.Fingerprint, Owner: first.Owner, Body: []byte(`{}`)}); err == nil {
		t.Fatal("late completion reactivated context")
	}
}

func TestReplayCapacityRefusesUncachedSuccessAndCleansExpiredParent(t *testing.T) {
	ctx := context.Background()
	s, err := Open(filepath.Join(t.TempDir(), "sessions.db"), bytes.Repeat([]byte{46}, 32), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err = s.ConfigureReplay(true, time.Minute, 1024); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	s.now = func() time.Time { return now }
	c, err := s.Create(ctx, bytes.Repeat([]byte{47}, 48))
	if err != nil {
		t.Fatal(err)
	}
	in := session.ReplayRequest{Token: c.Token, Fingerprint: strings.Repeat("c", 64), LeaseSeconds: 30}
	claim, err := s.BeginReplay(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.CompleteReplay(ctx, session.ReplayCompletion{Token: c.Token, Fingerprint: in.Fingerprint, Owner: claim.Owner, Body: bytes.Repeat([]byte{'x'}, 1100)}); err == nil {
		t.Fatal("capacity allowed an uncached success")
	}
	recovery, err := s.Lookup(ctx, c.Token)
	if err != nil || !recovery.RecoveryRequired {
		t.Fatal("capacity did not require recovery", err)
	}
	now = c.ExpiresAt
	if _, err = s.PurgeExpired(ctx); err != nil {
		t.Fatal(err)
	}
	var count int
	if err = s.db.QueryRow("SELECT COUNT(*) FROM replays").Scan(&count); err != nil || count != 0 {
		t.Fatal("expired parent retained ledger", count, err)
	}
}

// Exit without Close to exercise committed WAL records across a process loss,
// rather than relying only on graceful database restart tests.
func TestReplayAbruptExit(t *testing.T) {
	ctx := context.Background()
	master := bytes.Repeat([]byte{48}, 32)
	if mode := os.Getenv("BLUSTONE_TEST_REPLAY_CHILD"); mode != "" {
		s, err := Open(os.Getenv("BLUSTONE_TEST_REPLAY_PATH"), master, time.Hour)
		if err != nil {
			os.Exit(2)
		}
		if err = s.ConfigureReplay(mode != "volatile", time.Minute, 1024); err != nil {
			os.Exit(3)
		}
		c, err := s.Create(ctx, bytes.Repeat([]byte{49}, 48))
		if err != nil {
			os.Exit(4)
		}
		in := session.ReplayRequest{Token: c.Token, Fingerprint: strings.Repeat("d", 64), LeaseSeconds: 3}
		r, err := s.BeginReplay(ctx, in)
		if err != nil {
			os.Exit(5)
		}
		if mode != "pending" {
			if err = s.CompleteReplay(ctx, session.ReplayCompletion{Token: c.Token, Fingerprint: in.Fingerprint, Owner: r.Owner, Body: []byte(`{"result_code":1,"ret_data":{}}`)}); err != nil {
				os.Exit(6)
			}
		}
		_ = json.NewEncoder(os.Stdout).Encode(c.Token)
		os.Exit(0)
	}
	for _, mode := range []string{"durable", "volatile", "pending"} {
		t.Run(mode, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "sessions.db")
			command := exec.Command(os.Args[0], "-test.run=^TestReplayAbruptExit$")
			command.Env = append(os.Environ(), "BLUSTONE_TEST_REPLAY_CHILD="+mode, "BLUSTONE_TEST_REPLAY_PATH="+path)
			output, err := command.Output()
			if err != nil {
				t.Fatal("child failed", err)
			}
			var token string
			if json.Unmarshal(output, &token) != nil {
				t.Fatal("invalid child result")
			}
			s, err := Open(path, master, time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			if err = s.ConfigureReplay(mode != "volatile", time.Minute, 1024); err != nil {
				t.Fatal(err)
			}
			if mode == "pending" {
				now := time.Now().Add(4 * time.Second)
				s.now = func() time.Time { return now }
			}
			r, err := s.BeginReplay(ctx, session.ReplayRequest{Token: token, Fingerprint: strings.Repeat("d", 64), LeaseSeconds: 3})
			if err != nil {
				t.Fatal(err)
			}
			want := "recovery"
			if mode == "durable" {
				want = "completed"
			}
			if r.State != want {
				t.Fatalf("after process loss got %s, want %s", r.State, want)
			}
		})
	}
}
