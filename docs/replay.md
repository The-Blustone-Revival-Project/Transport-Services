# Opt-in replay tracking

This is restoration behavior. Client-side analysis does not establish how the original servers implemented replay protection. Backend authorization and atomic mutations remain necessary.

## Route policy

Every route defaults to `replay_guard: false`. Enable it only after confirming that two identical forms in one transport context represent a retry rather than two legitimate actions. Do not apply it to an entire catalog group. For example, an explicitly reviewed hunter-training route can override its group entry:

```json
{
  "path": "/gym/LevelUp",
  "backend": "game",
  "response": "envelope",
  "replay_guard": true
}
```

Discovery and built-in exchange are not replay-guarded. Unguarded routes retain their existing repeated-request and backend-failure behavior. The shipped configuration explicitly guards `/v2/account/RegisterGuest`: an exact retry within one transport context must return the original account credentials. New transport contexts remain separate registration intents, preserving guest reroll. Other shipped catalog defaults remain unguarded; login is deliberately not guarded. No claim is made that every mutation is safe to enable.

The identity is the transport token plus SHA-256 of the destination scope, a NUL separator, the exact public route, another NUL separator and the exact verified plaintext form bytes. Destination scope defaults to the resolved upstream URL, keeping different game servers independent even when they receive the same token and form. Because the request MAC is deterministic over those bytes, this matches the intended verified-signature identity without depending on its textual Base64 spelling. Nothing is parsed or reordered to manufacture equivalence. Different tokens, destinations, routes or form bytes have independent records. The ledger stores a hash of the token, the fingerprint and dispatch metadata, never request bodies or account credentials.

Adapters for one backend must use a consistent scope. If their internal upstream URLs differ, set the same explicit per-route `replay_scope` for that one logical backend. Never reuse a scope across independent worlds or tenants. If a backend interprets client certificates as tenant identity at a shared URL, give each tenant its own scope. This is part of reviewing a route before enabling its guard.

## Shared coordination and outcomes

The session service owns replay coordination behind its existing verified mTLS boundary. Adapters require `lookup`, `replay` and `invalidate` policy operations; ordinary backends receive none. The demonstration adapter identities have these operations, but that does not enable any route guards. Both adapter and session-service versions must be upgraded before enabling guards. Private endpoints are `POST /v1/replays/begin` and `POST /v1/replays/complete`; they are not client-facing operations.

1. Before forwarding, the session service commits a pending marker to SQLite with synchronous FULL durability. Only its returned random owner may complete that record. Failure to obtain ownership blocks dispatch.
2. Concurrent duplicates wait and poll for the first owner; they never obtain a replacement dispatch lease. Lease duration is the configured backend timeout rounded up to seconds, plus ten seconds for completion bookkeeping. It is a deadline for declaring uncertainty, not permission to retry execution.
3. A complete, valid HTTP 200 backend envelope is cached before replying to the client. This includes successful results and ordinary application failures. For a `response: data` route, the success envelope is constructed before caching. A duplicate gets the same logical envelope, signed/encrypted afresh for its transport context and compression negotiation.
4. A guarded backend timeout, connection failure, non-200 status, truncated/oversized body, invalid JSON/envelope, failed cache commit, or expired pending lease requires recovery. The service marks the context recovery-only and adapters send authenticated HTTP 200/code 3 without further backend dispatch. Conservative uncertainty handling also covers failures where no backend mutation actually occurred.
5. Pending records survive adapter/service restart. Before a pending lease expires, a duplicate waits; after expiry, any subsequent context lookup makes that session recovery-only, including for unguarded routes. There is no automatic second execution. Operations already dispatched before invalidation can still finish; they are not rolled back or cancelled by the ledger.

If completion was durably saved but the client response was lost, a retry receives the cached response. If completion was never durably acknowledged, transport cannot promise which backend changes committed. It sends recovery instead of inferring the result from a later rejection.

## Configuration and expiry

Configure these on the **session service**, consistently for all adapters sharing it. Compose exposes the same variables for environment substitution.

| Setting | Default | Meaning |
| --- | --- | --- |
| `REPLAY_CACHE_DURABLE` | `true` | `true`: encrypted response bodies in the existing SQLite database. `false`: response bodies only in the session-service process memory. Pending markers and completion tombstones remain durable in both modes. |
| `REPLAY_CACHE_TTL` | `15m` | Fixed response retention from completion, limited by the session expiry at completion. Hits do not renew it. Allowed: one second through seven days. |
| `REPLAY_CACHE_MAX_BYTES` | `67108864` (64 MiB) | Aggregate body-storage limit; durable mode counts encrypted body bytes. Allowed: 1 KiB through 1 GiB. Capacity exhaustion requires recovery rather than returning an uncached success. |

Durable bodies use the existing AES-GCM master key with replay-specific authenticated metadata. Cached logical envelopes are limited to 8 MiB, even if a deployment permits larger unguarded backend responses. SQLite must live on the persistent volume for crash/restart durability. Memory mode is shared across adapters through the service, not an independent cache per adapter; running several independent session-service processes over one SQLite file is unsupported.

With memory mode, restarting the session service loses bodies but preserves completion markers. A matching retry then receives code 3 rather than being forwarded again. Switching from durable to memory mode clears retained database response values, while preserving markers. Switching modes or changing the master key is an operator action, not a live reload. Normal SQLite page/WAL retention and backup handling still apply; clearing a value is not a secure filesystem erasure guarantee.

Expired bodies are removed lazily on replay traffic and during the existing startup/hourly housekeeping. **Their tombstones remain until the parent session expires.** An expired or missing cached body triggers code 3 on a matching retry; it never turns that retry into a fresh action. Session inactivity renewal does not extend cached-response TTL. Hard revocation and session expiry still deny key lookup.

The ledger caps retained records at 4,096 per transport session and 100,000 overall. Capacity errors block new guarded dispatch and request recovery. These bounds and the body-byte cap prevent an indefinitely active token from growing the ledger or cache without limit. There is no background redispatch or retry worker.

## Operational limits

This is not exactly-once delivery or a distributed transaction with the game database. It prevents duplicate forwarding within the retained token-scoped ledger and handles uncertainty conservatively. A fresh token creates a fresh replay namespace; account/game state must be reconciled on login. Replayed side effects across different tokens, differently encoded requests, or direct backend access remain backend concerns.

Protect the replay policy operation as strongly as transport key access: the service returns logical cached response contents to authorized adapters. Keys, tokens, fingerprints, owner secrets and payloads are not added to application logs. Monitor existing session-service availability and storage capacity; a failed service remains fail-closed.

BlueStacks has verified authenticated code 3 at login, where it displays session expiry and Exit. This change has automated transport/SQLite/mTLS coverage, not a completed active-gameplay client acceptance test. That remaining boundary should be exercised before enabling hunter-training guards in production.

Automated coverage includes two-adapter concurrent duplicate suppression, large response transfer through the private mTLS API, token/path/form isolation, ordinary cached business failures, invalid backend replies, fixed expiry, capacity handling, encrypted durable bodies, memory-only bodies, abrupt process exit with pending/completed records, and cleanup after session expiry. Recovery and replay changes are unreleased; build updated images from source rather than using the v1.0.0 bundle.
