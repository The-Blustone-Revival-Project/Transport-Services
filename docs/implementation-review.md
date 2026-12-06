# First implementation review

Prepared 6 December 2026.

## Suggested reading order

1. `internal/protocol/protocol.go`: the byte-level public protocol, with independent vectors in `protocol_test.go` and `testdata/vectors.json`.
2. `internal/session/session.go` and `internal/storage/sqlite.go`: the context interface, stable token/key identities and sliding expiry, hashed tokens and encryption at rest.
3. `internal/secure/tls.go` and `internal/sessionapi/http.go`: certificate verification, per-identity permissions and private context operations.
4. `internal/adapter/config.go`, `internal/routecatalog` and `internal/adapter/http.go`: exchange, exact form forwarding, backend envelope handling and response protection.
5. `internal/integration/transport_test.go`: the two-adapter acceptance demonstration.
6. `cmd`, `Dockerfile` and `compose.yaml`: process configuration, runtime lifecycle and packaging.

## Checks completed

- Go tests across the module and `go vet`.
- Local mTLS/SQLite load baseline with 10,000 sessions and 24 workers: 10,000 measured lookups, zero failures, approximately 758 requests/second and 90.52 ms p95; deployment capacity remains unestablished.
- Housekeeping deletion counts, database/WAL diagnostics, closed-store failures and startup/periodic log field redaction.
- Real TLS verification of distinct backend client identities on the same origin, independent backend CA bundles, CA-only TLS without identity inheritance, shared fallback, exact-upstream override isolation, redirect rejection and fail-closed trust errors.
- Response-shape/encryption separation, protection-failure no-plaintext fallback, in-flight completion during session outage, blocked new dispatch, discovery independence and recovery.
- Protected backend failure envelopes for codes 6/25/14, business-code preservation, and timeout behavior during headers/body reads.
- Protected route defaults, all 278 catalog paths, group overrides and invalid configuration rejection.
- Forwarded discovery without session lookup, unchanged form and response bytes, maintenance-code preservation, first-route registration and all 280 guide endpoints enabled.
- Independent synthetic AES-CBC, HMAC-SHA-384 and P-384/SHA-384 vectors.
- Real mTLS and SQLite integration with two adapters: shared contexts, 24 concurrent requests, protected re-exchange, adapter loss, revocation, forbidden identities and unavailable storage.
- Sliding inactivity expiry across repeated/concurrent lookups and restart; expired/revoked/corrupt contexts do not renew.
- SQLite restart persistence, wrong-master-key rejection, absence of plaintext derived keys/raw tokens in the closed database, expiry and cleanup.
- Backend result preservation, data wrapping, redirect rejection, body limits, and prevention of dispatch before verification or committed context creation.
- Metadata-only log checks, including synthetic OTP/login-credential/key/token redaction.
- A separate-process run of the actual Windows executables: session service, demo backend, two adapters, built-in health commands and smoke client with 12 concurrent requests.
- Development certificates accepted by Python's strict TLS verifier, independently of Go's TLS implementation.
- Static Linux/amd64 builds with CGO disabled and structural checks on Compose configuration.

Docker image builds and Compose runtime checks now pass on the local WSL 2 host, including Linux race tests, persistence, identity revocation, outage recovery and runtime isolation. See [Docker verification](docker-verification.md) for the environment, results and repeatable commands. Original APK acceptance has not been run. The demo supplies a synthetic backend, not account/game business logic.

## Accepted implementation policies

- Session inactivity timeout defaults to 24 hours; successful lookup extends it, with no absolute lifetime cap.
- A new exchange creates a fresh token; old contexts remain until expiry or revocation.
- Revocation applies to subsequent lookups, not work already holding a snapshot.
- Authorized transport adapters share the session pool. Independently operated partner transports may receive lookup-only access under independently revocable mTLS identities. Ordinary game backends do not need session-store access.
- Continued lookup may keep an old token alive, and revocation cannot withdraw keys already fetched. Both behaviors are accepted. Where tighter session-lifetime control is required, we host the transport adapter for the partner and grant the partner backend no direct session lookup access.
- Public error status/application-code mapping is an explicit restoration policy.
- Full backend envelopes carry business errors. Data-only wrapping always represents application success.
- The first SQLite session service is deliberately a single instance, with no local adapter key cache or high-availability database layer.

See `protocol.md`, `configuration.md` and `operations.md` for details.
