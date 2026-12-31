# Operations

## Logs and readiness

JSON stdout logs include service/instance identity, correlation ID, configured route, method, HTTP status and duration. The adapter generates the public correlation ID and passes it to the session service and backend. Unknown paths are logged as `unmatched`, not arbitrary client URLs. Built-in `/healthz` and `/readyz` probes are excluded; discovery readiness GETs use their configured route in request diagnostics. No bodies, query strings, tokens, OTPs, persisted login credentials, keys or raw backend errors are logged, including at debug level.

Use `docker compose logs -f`; the supplied local driver rotates logs. Infrastructure can collect them without application changes. Both executables provide a `health` subcommand, so runtime images need neither a shell nor curl.

Health reports liveness; readiness also checks session-service/storage availability. HTTPS adapter probes use normal CA/hostname verification; set `SSL_CERT_FILE` if a private public-listener CA is needed. Session-service probes always require an authorized mTLS identity. Store failure causes requests to fail closed.

## Session-service outages

Session-service requests have a five-second deadline. If lookup fails, the adapter returns HTTP 503 with a generic `result_code: 14` / null-data envelope and never dispatches the request to a backend. The error is unencrypted because no usable session key was retrieved; backend payloads and credentials are never included. Unknown, expired or revoked tokens instead return HTTP 401/code 3.

Key exchange publishes no token or successful exchange response until the session record is committed. If storage fails, exchange returns HTTP 503. A request that already obtained a context may finish normally and encrypt its response during an outage. There is no adapter key cache, automatic application retry or plaintext backend fallback. Subsequent requests resume after recovery; existing tokens require retained, unexpired, unrevoked SQLite records and the matching storage key. `SESSION_TTL` measures inactivity: each successful lookup renews expiry, so ongoing requests keep a session alive without an absolute age cutoff. A period without lookups longer than the timeout still expires the session; account credentials and battle state are separate backend concerns.

`/healthz` remains live while `/readyz` returns HTTP 503 when session access fails. Forwarded discovery does not consult the session service and can still reach its Platform-V backend in a running adapter. Discovery routed directly by ingress or served statically by the CDN is independent of adapter availability. Compose initially waits for a healthy session service before starting adapters. Docker health status alone neither restarts unhealthy containers nor removes them from ingress; configure infrastructure to act on readiness. With all origins unready, infrastructure may return its own unavailable response.

For discovery-specific ingress failover, **GET `/launcher/GetBaseInfo`** is a separate health contract on the existing path. It checks session readiness and sends the fixed form `app_code=_SR&res_ver=0&lang=en` to the configured discovery backend using its normal TLS identity. It accepts only HTTP 200 and an envelope with code 1 or 1002, a valid PV origin and a nonnegative resource version. It returns only `{"status":"ok"}` on HTTP 200, otherwise HTTP 503 with a sanitized unavailable status. The entire probe is bounded to five seconds; response reads are capped at 1 MiB (or the smaller configured response limit). Query strings are rejected. Caller credentials, body and metadata are not forwarded. No context or replay record is created. An absent/protected/data-mode discovery route fails the health check. Native POST behavior is unchanged.

GET probes and ordinary discovery POST responses carry `X-Blustone-Discovery-Origin: primary` to identify which backend answered during failover diagnostics. The fallback must support the same GET probe path and advertise a distinct origin marker. Configure a discovery-only ingress origin group with primary/secondary priority and caching disabled; do not send protected game/account APIs to a maintenance-only fallback.

## CDN and firewall boundary

The Go adapter serves HTTP directly; nginx is not required. Public ingress may terminate TLS and forward HTTP or HTTPS to the adapter. Restrict origin access to your ingress and use HTTPS to the origin when required by the network boundary. The private session service remains behind mTLS and is not exposed through the CDN.

Disable caching for protected APIs. Discovery cache and maintenance-rollout policy belong to Platform-V/CDN; avoid accidentally caching a restricted or client-specific response for everyone. Preserve POST bodies and `PV-AccessToken`, `PV-Signature` and the client's `Accept-Encoding`. Disable automatic response compression, decompression and body rewriting for protected traffic; preserve custom `Content-Encoding` values and the signed ciphertext exactly. Keep ingress deadlines above the configured backend deadline with allowance for session lookup, request upload and response processing; client deadlines may impose a smaller usable limit. A complete deployment walkthrough remains future work.

## SQLite and key protection

Only the session service opens SQLite. Use a local persistent volume, not a shared network filesystem. This iteration has one session-service instance; do not share its database file between instances. WAL mode, FULL synchronous commits and serialized DB access provide committed writes before tokens are returned. Expired records are removed once at startup and then every hour, with a five-second deadline per housekeeping cycle. Cleanup failure is logged and retried on the next cycle; session lookup independently rejects expired records. Revoked records remain until their expiry.

Each derived key is encrypted with AES-256-GCM using a random nonce and token hash as associated data. A separate 32-byte mounted master key protects the database; an authenticated canary rejects a mismatched key on startup. This iteration supports one master key, not online master-key rotation.

### Housekeeping diagnostics

The session service emits two metadata-only JSON events at startup and every hour:

| Event | Fields |
| --- | --- |
| `session_cleanup` | `trigger` (`startup` or `periodic`), `deleted_sessions`, `duration_ms` |
| `session_storage_stats` | `trigger`, `sessions`, `database_bytes`, `wal_bytes` |

`sessions` is the total remaining row count, including any revoked or expired rows not yet removed. File sizes are approximate point-in-time observations; WAL size is not the amount of live session data. No token, token hash, key, database path or raw database error is logged. Failures emit `session_cleanup_failed` or `session_storage_stats_failed`; a failed startup cleanup does not prevent service startup. Counts/sizes are sampled after deletion and can include concurrent activity. These diagnostics use the existing stdout logging and introduce no new public/admin endpoint.

### Manual compaction during maintenance

Normal deletion leaves free pages available for reuse; a database that retains its file size after cleanup is not necessarily growing without bound. SQLite's normal WAL checkpointing transfers committed WAL content into the main database and can recycle WAL space; it is distinct from shrinking the main database. We retain SQLite's checkpoint defaults and do not schedule `VACUUM`. See [SQLite VACUUM](https://www.sqlite.org/lang_vacuum.html) and [WAL checkpoints](https://www.sqlite.org/wal.html).

If disk diagnostics justify reclaiming space after an unusually large session population:

1. Enter maintenance and stop the session service gracefully. Adapters needing sessions become unready; do not compact the live production database through a competing process.
2. Back up the stopped database volume and preserve the matching storage key as described below. Ensure sufficient free disk space for a database rebuild.
3. Using a trusted SQLite CLI on an administrative host/container, mount the existing volume read/write and run the following against the actual database path. The runtime image is minimal and does not include the CLI; it need not be installed in the service image.

   ```sh
   sqlite3 /mounted/session-data/sessions.db ".timeout 5000" "PRAGMA wal_checkpoint(TRUNCATE);" "VACUUM;" "PRAGMA integrity_check;"
   ```

4. Check that checkpointing reports no busy result, that the command succeeds and that integrity checking reports `ok`. On error, keep the service stopped and investigate or restore the backup. Preserve file ownership for UID/GID 65532. Never manually delete a WAL file to recover disk space.
5. Restart the session service and confirm readiness and housekeeping diagnostics before restoring traffic. Startup cleanup will remove records that expired during maintenance. `VACUUM` does not renew sessions or rotate the storage key.

The path above is illustrative. In Compose the service's database is normally `/data/sessions.db` inside the `session-data` volume. Compaction is an operator maintenance procedure, not a new network-accessible service operation.

### Session-service load baseline

A repeatable synthetic benchmark creates 10,000 sessions, starts a real local mTLS session API backed by SQLite WAL/FULL and runs concurrent lookup-and-renew requests:

```sh
go test ./internal/integration -run '^$' -bench '^BenchmarkSessionServiceLookup10K$' -benchtime=10000x -count=1 -cpu=24
```

It reports requests/second, p95 lookup latency, row count and database/WAL bytes without printing tokens or keys. Setup is excluded from the timed result. This exercises the session service; it excludes the public adapter, game/account backends, CDN, remote-network latency and production storage. Rerun on the intended host/volume before drawing capacity conclusions. Ten thousand records is a dataset size, not a claim of 10,000 simultaneously issuing clients.

On 6 December 2026, the Windows/amd64 development host (Intel Core i9-14900K) completed 10,000 measured requests with 24 workers and no lookup failures: approximately 758 requests/second, 90.52 ms p95 latency, 2,609,152 database bytes and 4,144,752 WAL bytes. These are one local run, not a production throughput guarantee. The measured request phase lasted approximately 13.2 seconds; creation of the dataset and TLS setup were outside the measurement.

### Backup and restore

Use a maintenance window initially:

1. Stop the session service gracefully with `docker compose stop session-service`. Adapters become unready and fail requests needing storage.
2. Back up the complete stopped `session-data` volume, including any remaining DB/WAL/SHM files. Do not copy just the `.db` file while it is running.
3. Preserve the matching storage key separately through your secret-management process. Never upload it with the database or documentation.
4. Restore the volume with ownership for UID/GID 65532, mount the matching key, start the service and check readiness.

Restored expired contexts remain expired. An old backup can undo later revocations; consider invalidating previous sessions after disaster recovery. If discarding sessions is acceptable, start with an empty database and new master key. Original-client recovery from lost contexts is an acceptance item.

## Certificates and infrastructure

Use an external production CA/issuance process. Each adapter gets its own private key and certificate with exactly one registered URI identity. Clients verify service DNS names and trust chains. Renew certs by updating mounted material and restarting processes; coordinate CA changes using a trust-overlap window. Removing an identity from policy disables it on subsequent requests. Merely replacing its key file does not revoke already-loaded credentials.

Development certificates expire after seven days. The generated development CA, keys and storage master key must not be used in production. `certgen` runs as root only to initialize the development output mount and assigns files to UID/GID 65532; application containers run non-root. Each component receives only required mounted keys. Adapters receive neither the storage master key nor the CA private key.

The session service is a single point of failure. Multiple adapters provide adapter redundancy, not full datastore/service high availability. Storage is behind a small interface for future alternatives; no Azure dependency is introduced.

Ingress load balancing, public TLS termination, trusted proxy configuration, network policy, rate limiting, certificate automation, log shipping and external monitoring belong to infrastructure. Application authorization does not trust proxy identity headers. Backend HTTPS verifies certificates normally; optional backend mTLS supplies the service identity. Use named `backend_tls` settings for independent partner identities and trust bundles, with separate connection pools. Mount only the required partner credentials into each adapter, and restart it after renewal. Revocation of our client identity at a partner backend is enforced by that backend; removing a partner caller from our session-service policy is a separate action.

## Partner transport access policy

Independent partner transports may receive lookup-only session-service permission under their own revocable mTLS identities. Continued authorized lookup may keep an old transport token alive, and access revocation cannot withdraw keys already delivered to a partner. These behaviors are accepted for this deployment model.

Where tighter control over session lifetime and key handling is required, we operate the transport adapter on the partner's behalf. The partner backend receives decoded requests through the configured backend trust relationship and receives no direct session-service lookup permission or public transport keys. Session expiry/revocation policy remains enforced by our adapter and session service. This arrangement does not prevent the partner backend from retaining application data that it legitimately receives.

### Front Door discovery checks

The gateway maps HEAD / to GET /launcher/GetBaseInfo. Each adapter shares
one synthetic session and Platform-V check across concurrent probes and
keeps only its pass/fail result for 15 seconds after completion. The first
probe after expiry waits for a fresh check (five-second timeout). Failure
and recovery can each take up to 15 extra seconds to become visible.
Player POSTs always go upstream independently. HTTP responses remain
no-store. A restart clears the in-memory result.
