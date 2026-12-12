# Logs and optional analytics

## Basic logs always work

Transport has no runtime dependency on Grafana, Loki, Alloy or an external account. Both services write structured JSON to stdout. Use `docker compose logs -f adapter-a adapter-b session-service` without installing analytics. Existing Docker local-log rotation remains 10 MiB × three files per container. Startup, shutdown, policy, housekeeping and connection-error events remain available alongside request logs.

At the default `LOG_LEVEL=info`, each non-health HTTP exchange emits `http_request`. Public ingress generates its correlation ID; authenticated private calls retain it. Event fields include:

- `schema_version`, `service`, `instance_id`, `request_id`, known `route`, allowlisted `method`, HTTP `status`, `duration_ms`, request/response byte counts;
- `authenticated` and a purpose-separated, keyed `session_id` after signature verification, stable across adapters for that transport context;
- application `result_code` when known, `backend_ms`, replay outcome and `replay_wait_ms`;
- rate decision (`disabled`, `allowed`, `rejected`, `error`, `bypassed_recovery` or `not_applicable`), with quota/window/count/retry timing for decisions that consumed or rejected quota.

Every `LOG_SUMMARY_INTERVAL` (default `1m`, configurable one second through one year), each service emits a bounded `service_summary`: interval request count, failures (HTTP errors or application codes above 1), response bytes, total request duration, rate rejections, cache hits and recovery responses. It emits a final snapshot at shutdown. Summaries exclude health checks and reset after each emission; they do not retain per-session maps. Private session-service calls are included in that service's totals, so do not add all service counts together as client demand.

`request_bytes` is the HTTP content length (-1 when unknown), while `response_bytes` counts body bytes written. Unknown URL paths are logged as `unmatched`. Request/response bodies, query strings, tokens, OTPs, keys, request MACs, owner secrets, fingerprints, account IDs and raw client IP addresses are excluded. Session pseudonyms are correlation data, not credentials; restrict log access and retention. Per-request logs are unsampled at info level; raising `LOG_LEVEL` suppresses info events and makes analytics incomplete. The pipeline intentionally adds no raw-payload debug mode.

## Optional Docker analytics

The overlay adds pinned open-source images: Grafana OSS 13.4.0, Loki 3.7.11 and Alloy 1.22.1. It does not start with the base Compose file. There is no hosted subscription or external telemetry destination. Only labelled application containers from the selected Compose project are collected. Session IDs and request IDs remain JSON fields, not Loki index labels.

1. Build current transport images and prepare its normal development certificates as described in README. Published v1.0.0 images do not contain these logging, rate-limit or replay changes.
2. Generate the Grafana credential once from the repository root:

   ```powershell
   ./tools/New-AnalyticsPassword.ps1
   ```

   This creates ignored `.secrets/grafana-admin-password` using cryptographic randomness and refuses to overwrite it. Read that local file to obtain the password; it is not printed by the helper. On Linux, create the same file with a securely generated password and restrictive permissions. Do not commit it. Grafana receives it as a mounted Compose secret, not a command-line argument or repository environment value.
3. Start the optional stack:

   ```sh
   docker compose -f compose.yaml -f compose.analytics.yaml --profile analytics up --build -d
   ```

4. Open `http://127.0.0.1:3000`, sign in as `admin` using that password, and select **Dashboards → Transport → Blustone Transport**. Set `GRAFANA_PORT` to choose another loopback port. The provisioned dashboard shows request rates, latency, application errors, rate decisions, replay outcomes, busiest session windows, request diagnostics and service events.

Neither Loki nor Alloy publishes a host port. The monitoring network is private; Grafana is loopback-bound with anonymous access and sign-up disabled. Do not expose unauthenticated Loki or the Docker API publicly. Remote Grafana access should use your authenticated infrastructure ingress/TLS. No public game/account routes depend on analytics readiness.

Alloy runs as UID/GID 473 and reads Docker's API through a read-only socket mount. `DOCKER_GID` supplies an additional socket-access group (default 0, verified with Docker Desktop). On Linux, set it to the socket's group ID, for example the output of `stat -c '%g' /var/run/docker.sock`. **Read-only mounting does not make Docker API permissions read-only.** Treat the collector as a trusted host-administration component, constrain its deployment/access accordingly, or substitute an externally managed restricted log collector. Its discovery filters constrain collection, not Docker authorization. No application container receives that socket.

## Retention and operations

Loki uses the `loki-data` volume with filesystem storage and seven-day retention (`retention_period: 168h` in `analytics/loki.yaml`). Its compactor removes old chunks asynchronously; deletion is not immediate at the retention boundary. Grafana configuration and Alloy read positions persist in `grafana-data` and `alloy-data`. Normal `docker compose down` keeps these volumes. `down -v` destroys them and should not be used casually.

Changing Loki retention/configuration requires a restart. Plan disk space, backups and retention for observed traffic. Docker rotation bounds local container logs, not Loki's total volume. If collection is offline longer than locally retained logs, those events cannot be recovered from Docker; service summaries do not reconstruct missing per-request history. An unavailable collector/Loki does not become an application dependency.

To stop just analytics, preserving the transport and data:

```sh
docker compose -f compose.yaml -f compose.analytics.yaml --profile analytics stop grafana alloy loki
```

Inspect pipeline problems with the same command followed by `logs grafana alloy loki`. Recreating Grafana does not reset an already initialized admin password; change it through Grafana's supported administration flow. The helper only initializes a new credential file.

## Choosing rate thresholds

Keep `RATE_LIMIT_ENABLED=false` while gathering normal traffic. `authenticated=true` request events let you aggregate all adapters/routes for each pseudonymous session over candidate windows. The dashboard's busiest-session panel uses a one-minute observation window as an example, not an enforced recommendation. Inspect normal bursts, retries and replay waits before selecting a quota. Request-log demand includes denied requests; the limiter's `rate_count` counts admitted requests only. Observed pseudonyms change with newly negotiated contexts.

Example LogQL for per-session requests over one minute:

```logql
sum by (session_id) (
  count_over_time({job="blustone-transport"} | json | msg="http_request"
    | authenticated="true" | session_id!="" [1m])
)
```

## Third-party licenses

Our authored code/configuration remains GPLv3. Grafana OSS and Loki are separate AGPLv3 programs; Alloy is Apache-2.0. Their images are pulled from upstream and retain their licenses. The overlay is not a relicensing of those components. If redistributing images or modifying components, preserve notices and meet their applicable corresponding-source/network-source requirements. Upstream sources and license records:

- https://github.com/grafana/grafana/tree/v13.4.0
- https://github.com/grafana/loki/tree/v3.7.11
- https://github.com/grafana/alloy/tree/v1.22.1

These versions were checked against upstream releases and pulled for local validation on 2026-12-12. Review upstream updates deliberately; deployment does not float on `latest` tags.

Local acceptance used an isolated Compose project and fresh synthetic transport contexts: calls split across two adapters produced authenticated results 1, 1 and 26 under a test-only quota of two; all three request records correlated in Loki without raw credentials/payloads. Basic service summaries were collected and all eight provisioned dashboard queries executed successfully through Grafana's datasource proxy. The test override is not the shipped policy: enforcement remains disabled in the base configuration.
