// SPDX-License-Identifier: GPL-3.0-only

// Package app contains process configuration and lifecycle, not protocol logic.
package app

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"blustone-transport/internal/observability"
	"blustone-transport/internal/secure"
)

func Env(name, fallback string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return fallback
}
func Logger(service string) *slog.Logger {
	var level slog.Level
	if level.UnmarshalText([]byte(Env("LOG_LEVEL", "info"))) != nil {
		level = slog.LevelInfo
	}
	return slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: level})).With("service", service, "instance_id", Env("INSTANCE_ID", service))
}

func JSONFile(path string, value any) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || info.Size() > 1<<20 {
		return errors.New("configuration file too large or unreadable")
	}
	d := json.NewDecoder(io.LimitReader(f, 1<<20))
	d.DisallowUnknownFields()
	if err = d.Decode(value); err != nil {
		return err
	}
	if d.Decode(new(any)) != io.EOF {
		return errors.New("trailing configuration data")
	}
	return nil
}

func Duration(name string, fallback time.Duration) (time.Duration, error) {
	d, e := time.ParseDuration(Env(name, fallback.String()))
	if e != nil || d < time.Second || d > 365*24*time.Hour {
		return 0, errors.New("invalid duration: " + name)
	}
	return d, nil
}

func Run(ctx context.Context, server *http.Server, tlsEnabled bool, logger *slog.Logger) error {
	interval, err := Duration("LOG_SUMMARY_INTERVAL", time.Minute)
	if err != nil {
		return err
	}
	summary := observability.NewSummary(logger)
	server.Handler = summary.Wrap(server.Handler)
	go summary.Run(ctx, interval)
	defer summary.Emit()
	server.ReadHeaderTimeout = 5 * time.Second
	server.ReadTimeout = 20 * time.Second
	if server.WriteTimeout == 0 {
		server.WriteTimeout = 30 * time.Second
	}
	server.IdleTimeout = 60 * time.Second
	server.MaxHeaderBytes = 16 << 10
	server.ErrorLog = log.New(observability.ServerErrors{Log: logger}, "", 0)
	result := make(chan error, 1)
	go func() {
		if tlsEnabled {
			result <- server.ListenAndServeTLS("", "")
		} else {
			result <- server.ListenAndServe()
		}
	}()
	logger.Info("service_started", "listen", server.Addr, "tls", tlsEnabled)
	select {
	case err := <-result:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
		logger.Info("service_stopping")
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdown); err != nil {
			_ = server.Close()
			return err
		}
		return nil
	}
}
func Signals() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
}

func PublicTLS(cert, key string) (*tls.Config, error) {
	if cert == "" && key == "" {
		return nil, nil
	}
	pair, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		return nil, err
	}
	return &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}}, nil
}

// Health is also used by Docker; no shell or curl is needed in runtime images.
func Health(url string, mtls bool) error {
	t := &http.Transport{}
	if mtls {
		var err error
		t.TLSClientConfig, err = secure.Client(Env("HEALTH_CERT_FILE", os.Getenv("MTLS_CERT_FILE")), Env("HEALTH_KEY_FILE", os.Getenv("MTLS_KEY_FILE")), os.Getenv("MTLS_CA_FILE"))
		if err != nil {
			return errors.New("health TLS configuration failed")
		}
	}
	c := http.Client{Transport: t, Timeout: 4 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	r, err := c.Get(url)
	if err != nil {
		return errors.New("health endpoint unavailable")
	}
	r.Body.Close()
	if r.StatusCode != 200 {
		return errors.New("unhealthy status " + strconv.Itoa(r.StatusCode))
	}
	return nil
}

func HasArg(name string) bool { return len(os.Args) > 1 && strings.EqualFold(os.Args[1], name) }
