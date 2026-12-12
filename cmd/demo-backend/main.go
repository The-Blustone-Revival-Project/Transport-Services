// SPDX-License-Identifier: GPL-3.0-only

// demo-backend is synthetic development infrastructure, not a game server.
package main

import (
	"encoding/json"
	"net/http"
	"os"

	"blustone-transport/internal/app"
)

func main() {
	logger := app.Logger("demo-backend")
	ctx, cancel := app.Signals()
	defer cancel()
	if app.HasArg("health") {
		if app.Health(app.Env("HEALTH_URL", "http://localhost:8090/healthz"), false) != nil {
			os.Exit(1)
		}
		return
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })
	mux.HandleFunc("POST /demo/echo", func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		if r.ParseForm() != nil {
			w.WriteHeader(400)
			return
		}
		// Only synthetic demonstration fields are returned, never credentials.
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"result_code": 1, "ret_data": map[string]string{"message": r.PostForm.Get("message"), "backend": "synthetic-demo"}})
	})
	if app.Run(ctx, &http.Server{Addr: app.Env("LISTEN_ADDR", ":8090"), Handler: mux}, false, logger) != nil {
		os.Exit(1)
	}
}
