// SPDX-License-Identifier: GPL-3.0-only

package integration

import (
	"bytes"
	"context"
	"io"
	"log"
	"log/slog"
	"net/http/httptest"
	"path/filepath"
	"sort"
	"sync/atomic"
	"testing"
	"time"

	"blustone-transport/internal/devpki"
	"blustone-transport/internal/secure"
	"blustone-transport/internal/sessionapi"
	"blustone-transport/internal/storage"
)

// BenchmarkSessionServiceLookup10K uses a real local mTLS HTTP service and SQLite
// FULL/WAL commits. It is a session-service baseline, not full game/CDN capacity.
func BenchmarkSessionServiceLookup10K(b *testing.B) {
	ctx := context.Background()
	certs := b.TempDir()
	if err := devpki.Generate(certs); err != nil {
		b.Fatal(err)
	}
	store, err := storage.Open(filepath.Join(b.TempDir(), "sessions.db"), bytes.Repeat([]byte{41}, 32), 24*time.Hour)
	if err != nil {
		b.Fatal(err)
	}
	defer store.Close()
	tokens := make([]string, 10000)
	key := bytes.Repeat([]byte{42}, 48)
	for i := range tokens {
		created, err := store.Create(ctx, key)
		if err != nil {
			b.Fatal(err)
		}
		tokens[i] = created.Token
		clear(created.Key)
	}
	serverTLS, err := secure.Server(filepath.Join(certs, "session-service.crt"), filepath.Join(certs, "session-service.key"), filepath.Join(certs, "ca.crt"))
	if err != nil {
		b.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	server := httptest.NewUnstartedServer(sessionapi.Handler(store, func() (sessionapi.Policy, error) {
		return sessionapi.Policy{"spiffe://blustone.local/adapter-a": {"lookup"}}, nil
	}, logger))
	server.TLS = serverTLS
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	defer server.Close()
	clientTLS, err := secure.Client(filepath.Join(certs, "adapter-a.crt"), filepath.Join(certs, "adapter-a.key"), filepath.Join(certs, "ca.crt"))
	if err != nil {
		b.Fatal(err)
	}
	client, err := sessionapi.NewClient(server.URL, clientTLS)
	if err != nil {
		b.Fatal(err)
	}
	latencies := make([]time.Duration, b.N)
	var issued, failed atomic.Int64
	b.ResetTimer()
	started := time.Now()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			i := int(issued.Add(1) - 1)
			start := time.Now()
			out, err := client.Lookup(ctx, tokens[i%len(tokens)])
			latencies[i] = time.Since(start)
			if err != nil || !bytes.Equal(out.Key, key) {
				failed.Add(1)
			}
			clear(out.Key)
		}
	})
	elapsed := time.Since(started)
	b.StopTimer()
	if failed.Load() != 0 {
		b.Fatalf("%d lookup failures", failed.Load())
	}
	sort.Slice(latencies, func(i, j int) bool { return latencies[i] < latencies[j] })
	b.ReportMetric(float64(b.N)/elapsed.Seconds(), "requests/s")
	if b.N > 0 {
		b.ReportMetric(float64(latencies[(b.N-1)*95/100])/float64(time.Millisecond), "p95-ms")
	}
	stats, err := store.Stats(ctx)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportMetric(float64(stats.Sessions), "sessions")
	b.ReportMetric(float64(stats.DatabaseBytes), "db-bytes")
	b.ReportMetric(float64(stats.WALBytes), "wal-bytes")
}
