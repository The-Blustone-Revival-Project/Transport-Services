# Reading the transport code

Start with `cmd/adapter/main.go` and `cmd/session-service/main.go`. They load configuration and connect components; business behavior lives under `internal/`. Go's `internal` directory restricts these packages to this module. Tests beside each implementation use synthetic data.

## Follow one client request

1. `internal/adapter/config.go` expands catalog groups into an exact-path route map and validates destinations. Defaults are protected transport, envelope responses and replay guarding off. Discovery is the explicit unprotected exception; key exchange has its own built-in handler.
2. `internal/adapter/http.go` looks up the transport context, verifies/decrypts the request, and checks recovery state before rate admission. The `Context` identifies a transport key, not an authenticated player. Backends still validate PVID/OTP and ownership.
3. `internal/adapter/rate.go` asks the shared service for quota admission only when the context advertises an enabled policy. A rejection does not create a replay completion or call the backend.
4. `internal/adapter/replay.go` coordinates a guarded operation. New ownership must be committed before dispatch. A duplicate waits or receives the saved logical envelope. An expired lease requires recovery; it never authorizes a second execution.
5. The HTTP handler forwards the exact verified form bytes to the configured backend. A guarded response must be saved before it is sent to the client. Unguarded failures retain their existing error mapping in `internal/adapter/errors.go`.
6. `internal/protocol/protocol.go` protects the response. Cached responses are logical JSON envelopes, not captured ciphertext; each reply uses the current request's supported compression and its transport key.

The ordering prevents an unauthenticated request from consuming a quota or obtaining cached data, and prevents a quota rejection from becoming a cached business result. Recovery-only contexts can still receive their terminal response after the normal quota is exhausted.

## Shared state and crashes

`internal/session` defines the storage-independent contracts. `internal/sessionapi/http.go` exposes them only through verified mTLS and explicitly authorized certificate operations. The same request ID follows internal calls, including replay completion after a client disconnect.

`internal/storage/sqlite.go` owns the authoritative database connection, encrypted key storage and inactivity renewal. The persisted integer `revoked` column encodes active (0), hard revoked (1) and recovery-only (2); SQL literals retain that existing on-disk encoding. Hard revocation removes access to the key. Recovery-only state retains the key until its existing expiry so the adapter can send authenticated code 3 without dispatching further business work.

`internal/storage/replay.go` owns both the durable dispatch ledger and the optional volatile response map. Its mutex coordinates the two. Run one authoritative session-service process for a database; the memory map is not a multi-process cache. Committed pending records and completion tombstones survive process loss in both durability modes. Expiring a response body never makes its operation executable again.

`internal/storage/rate.go` atomically counts admitted requests in a rolling window. Rejections do not move the retry deadline. Enforcement defaults to disabled, so normal traffic incurs no rate counter writes. The window and admission count are shared across adapters, not maintained separately at each listener.

For guarded operations, a timeout or failed completion acknowledgement does not prove whether the backend committed. The safe result is authenticated recovery. This is not a distributed transaction with the game database and does not promise exactly-once execution across newly negotiated tokens.

## Logs and deployment

`internal/observability` shares small, allowlisted per-request markers between the request logger and the interval summary. It never retains bodies or credentials. Session pseudonyms are keyed and purpose-separated; they provide correlation without logging the access token. `internal/app/app.go` owns process lifecycle, stdout logging, summaries and graceful shutdown.

The base Compose file runs the application with bounded local log rotation. `compose.analytics.yaml` adds optional collection, storage and dashboards; applications do not depend on those containers. Configuration and operational details are in [rate limits](rate-limits.md), [replay tracking](replay.md), [recovery](recovery.md) and [logging/analytics](analytics.md).

When changing behavior, follow the relevant existing tests first. They cover public crypto framing, private mTLS authorization, concurrent admission/dispatch, persistence and abrupt process loss. Keep real account data, captures, certificates and keys outside version control.
