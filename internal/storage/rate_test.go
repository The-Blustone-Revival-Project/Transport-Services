// SPDX-License-Identifier: GPL-3.0-only

package storage

import (
	"bytes"
	"context"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestRateRollingWindowConcurrentTokensAndRestart(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "sessions.db")
	master := bytes.Repeat([]byte{61}, 32)
	s, err := Open(path, master, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	s.now = func() time.Time { return now }
	a, err := s.Create(ctx, bytes.Repeat([]byte{62}, 48))
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.Create(ctx, bytes.Repeat([]byte{63}, 48))
	if err != nil {
		t.Fatal(err)
	}
	if err = s.ConfigureRate(true, 7, time.Minute, 26); err != nil {
		t.Fatal(err)
	}
	var accepted atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 30; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			d, e := s.CheckRate(ctx, a.Token)
			if e != nil {
				t.Error(e)
				return
			}
			if d.Allowed {
				accepted.Add(1)
			} else if d.ResultCode != 26 || d.RetryAfterMS != 60000 {
				t.Error("bad denial", d)
			}
		}()
	}
	wg.Wait()
	if accepted.Load() != 7 {
		t.Fatal("quota not atomic", accepted.Load())
	}
	d, err := s.CheckRate(ctx, b.Token)
	if err != nil || !d.Allowed {
		t.Fatal("tokens shared quota", err)
	}
	s.Close()
	s, err = Open(path, master, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.now = func() time.Time { return now }
	_ = s.ConfigureRate(true, 7, time.Minute, 26)
	d, err = s.CheckRate(ctx, a.Token)
	if err != nil || d.Allowed {
		t.Fatal("restart reset quota", err)
	}
	now = now.Add(time.Minute - time.Millisecond)
	d, err = s.CheckRate(ctx, a.Token)
	if err != nil || d.Allowed || d.RetryAfterMS != 1 {
		t.Fatal("rolling window boundary", d, err)
	}
	now = now.Add(time.Millisecond)
	d, err = s.CheckRate(ctx, a.Token)
	if err != nil || !d.Allowed || d.Count != 1 {
		t.Fatal("rolling window did not expire", d, err)
	}
	_ = s.ConfigureRate(false, 7, time.Minute, 26)
	for i := 0; i < 20; i++ {
		d, err = s.CheckRate(ctx, a.Token)
		if err != nil || d.Enabled || !d.Allowed {
			t.Fatal("disabled rate limit enforced")
		}
	}
}
