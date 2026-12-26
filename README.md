# Blustone Transport Services

[Execution modes](docs/execution-modes.md)

Public protocol adapters and shared transport-session infrastructure for Blustone's restored online services.

**Version 1.0.0** - [release notes and downloads](https://github.com/The-Blustone-Revival-Project/Transport-Services/releases/tag/v1.0.0). The Docker bundle runs prebuilt images without a Go installation; [release instructions](docs/releases/v1.0.0.md) explain loading images and generating local development credentials.

The current source also includes **unreleased authenticated recovery, opt-in replay tracking, configurable rate limits and enhanced logging/analytics**. Those features are not in the published v1.0.0 images.

## Start the Docker demonstration

The demonstration runs **two independent adapters and one mTLS session service backed by SQLite**. Public routing/load balancing belongs to infrastructure. The same session works through either adapter without sticky sessions. Successful session lookups renew the configurable inactivity timeout (default 24 hours), keeping active play from hitting an absolute session-age limit.

Install Docker with Compose support, then run from this directory:

```sh
docker compose --profile tools run --rm --build certgen
docker compose up --build -d
docker compose --profile tools run --rm --build smoke-client
docker compose logs -f adapter-a adapter-b session-service
```

The certificate command creates development-only certificates and a random storage-encryption key in `.secrets/`. It refuses to overwrite existing material. Certificates expire after seven days; these are not production credentials.

Adapters listen on **localhost:8081** and **localhost:8082**. The session service and synthetic backend are not published on the host. The smoke client exchanges keys through A, calls B using that session, then checks concurrent requests through both. **277 guide endpoints are enabled**: 276 forwarding paths (including ordinary discovery) plus built-in key exchange. `/launcher/GetBaseInfo` is first in the configured routes and forwards to `platform`; `/demo/echo` remains an additional synthetic smoke-test route. The default `platform` and `game` backend names both point to the demo backend; replace these two origins with your real services. The demo backend implements only `/demo/echo`, so documented APIs return a backend-failure envelope until real services are connected.

Both application images run as a non-root user with a read-only root filesystem. SQLite uses the `session-data` volume. Expired sessions are cleaned at startup and every hour, with count, duration and database/WAL-size diagnostics in the logs. Certificates/keys are mounted at runtime, never baked into images. JSON logs go to stdout; Docker rotates them at 10 MB with three files per container.

`docker compose down` retains the database volume. **Do not regenerate `storage.key` while keeping an existing database.** The service rejects a mismatched key. See [operations](docs/operations.md) for backup, restore and renewal.

## Components

| Directory | Responsibility |
| --- | --- |
| `internal/protocol` | P-384 exchange, SHA-384 derivation, HMAC-SHA-384, AES-CBC and response compression; no HTTP/storage dependency |
| `internal/session` | Storage-independent context model and interface |
| `internal/storage` | SQLite with hashed tokens and AES-GCM-encrypted keys |
| `internal/sessionapi` | Private mTLS create/lookup/revoke API and adapter client |
| `internal/adapter` | Exact public routes, verification and backend dispatch |
| `internal/routecatalog` | Bundled documented paths, grouped for configuration |
| `internal/secure`, `internal/observability` | TLS configuration and allowlisted JSON logging |
| `cmd/adapter`, `cmd/session-service` | Independently built/deployed applications |
| `cmd/devcert`, `cmd/demo-backend`, `cmd/smoke-client` | Development tools and synthetic demonstration |

If you are new to Go: `cmd` packages are executable entry points. `internal` packages are components restricted to this module. `go.mod`/`go.sum` pin dependencies; `_test.go` files contain tests.

The [code tour](docs/code-tour.md) follows a request through authentication, rate admission, replay coordination, backend dispatch and logging, and explains the ownership and crash-recovery boundaries.

## Local development

Use Go **1.26 or later**; Docker builds pin Go 1.27.4. SQLite uses the pure-Go `modernc.org/sqlite` driver, so ordinary builds need no C compiler.

```sh
go test ./...
go vet ./...
go run ./cmd/devcert -out .secrets
```

Tests use independent synthetic crypto vectors and real TLS/SQLite integration. They cover cross-adapter requests, concurrency, protected re-exchange, adapter loss, certificate authorization, revocation, expiry, persistence, backend limits and log redaction. They do not contact an original service.

Build images independently:

```sh
docker build --build-arg COMMAND=adapter -t blustone-transport-adapter:local .
docker build --build-arg COMMAND=session-service -t blustone-transport-session:local .
```

## Connecting backends

[Logging and optional analytics](docs/analytics.md) provides per-request JSON logs, periodic service summaries and an optional Grafana/Loki/Alloy Docker overlay. Basic logs work with no analytics installation.

[Aggregate token rate limits](docs/rate-limits.md) are configurable and disabled by default.

See [authenticated recovery](docs/recovery.md) for explicit session invalidation and protected code 3 responses.

[Replay tracking](docs/replay.md) is available with explicit per-route opt-in. A shared SQLite dispatch ledger coordinates adapters; completed responses can use durable encrypted SQLite storage or shared-service memory. Guest registration (`/v2/account/RegisterGuest`) is explicitly guarded so a same-context retry returns the originally issued identity/credentials. Other default catalog routes remain unguarded until reviewed and enabled.

Configure backend origins once in `ROUTES_FILE`, then assign documented route groups to them:

```json
{
  "backends": {"accounts": "https://accounts.example", "world": "https://world.example"},
  "groups": {
    "account": {"backend": "accounts"},
    "game": {"backend": "world"}
  },
  "routes": [{"path":"/launcher/GetBaseInfo","backend":"accounts","protected":false}]
}
```

The bundled catalog contains 275 forwarding paths across `account`, `game`, `message`, `purchase`, `push`, `relation` and `tracker`. The default Compose configuration enables all seven groups. You can remove groups your deployment does not serve. These are configuration labels, not a requirement to run separate servers. Each path is registered exactly; a group does not enable arbitrary URL prefixes. Individual routes can override a group's destination. Set `"backend_timeout": "30s"` in the same configuration to change the backend deadline (default `15s`). Normal routes require protected transport by default; `response` defaults to `envelope`. See [configuration](docs/configuration.md) for subsets and overrides.

Discovery is implemented by Platform-V, independently of transport. The adapter only forwards its ordinary form request and preserves the response envelope; it has no discovery template, resource-version echo or server-registry logic. Infrastructure may route this path directly to Platform-V or serve a complete static maintenance response at the CDN. Route lookup uses a map, so listing discovery first improves readability rather than lookup speed. Restart adapters after route or TLS configuration changes.

 Verified form bytes are forwarded unchanged, without transport credentials or arbitrary client headers. Backends enforce PVID/OTP authentication and world authorization through the centralized account service. That account endpoint is outside this repository's scope.

Backends return either a full `result_code`/`ret_data` envelope or a JSON data value on a `response: "data"` route. Response shape and encryption are independent: both modes are signed and encrypted on protected routes. If response protection fails, only a generic error is returned; backend data is never sent as plaintext. Data-only mode always represents success; use envelope mode for business errors. The adapter applies response protection and never automatically retries ambiguous mutations. On unguarded routes, backend timeouts return `PV_TIMEOUT` (6), connection failures `PV_CANNOT_CONNECT_SERVER` (25), and other backend failures `PV_HTTP_STATUS_5XX` (14). These use HTTP 200 with the normal protected envelope so the client can read the specific result code. Guarded uncertain outcomes instead require authenticated code 3 recovery; see [replay tracking](docs/replay.md). See [compatibility notes](docs/protocol.md#backend-failure-compatibility-review) for the static review and remaining client tests.

Optional HTTPS listening and backend mTLS are supported. Each named backend can have its own client certificate and CA bundle through `backend_tls`; shared environment settings remain the fallback. See [per-backend TLS configuration](docs/configuration.md#per-backend-tls-and-partner-identities). Public TLS termination and load balancing remain infrastructure responsibilities. Shared-session access always requires mTLS.

## Review boundaries

This implementation has passed native and Docker verification; see the [container test report](docs/docker-verification.md). [Protocol notes](docs/protocol.md) distinguish analyzed wire rules from restoration policies. The instrumented client has exercised bootstrap and login recovery; active-gameplay acceptance awaits gameplay implementation. Bzip2 output, additional historical protocol variants and production certificate automation are not implemented. Responses support raw DEFLATE and gzip, both advertised by the analyzed client, or encrypted uncompressed bodies when neither is requested.

The reference is [Online Services documentation v0.1.0](https://github.com/The-Blustone-Revival-Project/Online-Services/releases/tag/v0.1.0). This implementation is client-analysis-derived, not a clean-room claim. No copied client implementation or original binaries are included.

Never commit real private keys, tokens, OTPs, persisted login credentials or captured player data. Tests and demo requests use synthetic data.

## License

Unless otherwise noted, this project's authored source code, tests, documentation and configuration are licensed under the **GNU General Public License, version 3 only** (`GPL-3.0-only`). See [LICENSE](LICENSE) for the full terms; application images also contain it at `/LICENSE`. The software is provided without warranty, as described there.

Third-party dependencies and independently deployed images retain their own licenses; this grant does not relicense them. See the [analytics third-party license notes](docs/analytics.md#third-party-licenses) for Grafana, Loki and Alloy. No original client code or binaries are included under this license.


Platform-V discovery is available through [config/routes.platformv.json](config/routes.platformv.json) and `compose.platformv.yaml`. This profile serves platform routes only. For game traffic, start with [the multi-world example](config/routes.worlds.example.json) and [configure world and platform identities](docs/configuration.md#routing-multiple-worlds). Use the matching PV `compose.transport.yaml` on the shared `blustone-platformv-internal` network, with compatible adapter/backend mTLS certificates. Discovery preserves the PV envelope, is unprotected before key exchange, and has replay guard explicitly disabled. Guest registration stays guarded and Login stays unguarded. See the PV discovery guide for operator configuration.
