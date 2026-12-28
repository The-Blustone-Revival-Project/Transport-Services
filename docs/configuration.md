# Configuration

Settings come from environment variables, route JSON and mounted certificate files. Startup fails on missing required configuration. The private session API always requires mTLS.

Internal TLS now requires TLS 1.3 and hybrid P-384 + ML-KEM-1024 key establishment (`SecP384r1MLKEM1024`), with no classical-only fallback. This applies to the session service and HTTPS backend clients, including named per-backend trust settings. Update all peers before deploying; older TLS implementations can fail the handshake. Public client-facing TLS remains separate for compatibility. Certificate authentication still uses conventional X.509 signatures; this is not a claim of fully post-quantum mTLS. Plain HTTP demo origins remain unencrypted and must be replaced with HTTPS/mTLS for real account deployment.

## Adapter

| Variable | Default / requirement |
| --- | --- |
| `LISTEN_ADDR` | `:8080` |
| `ROUTES_FILE` | Required route JSON path |
| `SESSION_URL` | Required HTTPS session-service origin, without path, query or userinfo |
| `MTLS_CERT_FILE`, `MTLS_KEY_FILE`, `MTLS_CA_FILE` | Required adapter client identity and service-trust bundle |
| `PUBLIC_TLS_CERT_FILE`, `PUBLIC_TLS_KEY_FILE` | Optional pair to listen with HTTPS; otherwise infrastructure terminates public TLS |
| `BACKEND_MTLS_CERT_FILE`, `BACKEND_MTLS_KEY_FILE`, `BACKEND_CA_FILE` | Optional shared backend mTLS fallback; set all three together. Named `backend_tls` entries replace it. |
| `HEALTH_URL` | `http://localhost:8080/readyz`; adjust for direct HTTPS |
| `LOG_LEVEL` | `info`; also `debug`, `warn`, `error` |
| `INSTANCE_ID` | `adapter`; use a distinct value per instance |

The default Compose configuration, `config/routes.demo.json`, enables 277 documented endpoints: 275 protected forwarding paths from all seven groups, an ordinary forwarded discovery route and built-in key exchange. It also retains the synthetic `/demo/echo` route. The `game` group uses the `game` backend; the other six groups use `platform`. Both origins initially point to the synthetic demo backend, which implements only the echo route. Fixed HTTP game destinations are for isolated mocks. Use the world table and mTLS for integrated services, even for one world.

Backend origins are reusable names. Groups expand to exact paths from the bundled documented catalog:

```json
{
  "backends": {"platform": "https://accounts.example", "world": "https://world-a.example"},
  "backend_tls": {
    "platform": {"platform_login": true, "ca_file": "ca.crt", "cert_file": "pv.crt", "key_file": "pv.key"},
    "world": {"ca_file": "ca.crt", "cert_file": "game.crt", "key_file": "game.key"}
  },
  "platform_hosts": ["pv.example"],
  "worlds": {"play.example": {"world_id": 1, "backend": "world"}},
  "groups": {
    "account": {"backend": "platform"},
    "purchase": {"backend": "platform"}
  },
  "routes": [
    {"path": "/launcher/GetBaseInfo", "backend": "platform", "protected": false, "response": "envelope"},
    {"path": "/card_handler/ToggleLock", "response": "envelope"}
  ]
}
```

| Group | Paths |
| --- | ---: |
| account | 6 |
| game | 229 |
| message | 9 |
| purchase | 4 |
| push | 2 |
| relation | 24 |
| tracker | 2 |

Group labels are deployment conveniences, not evidence of original host topology. Configuring `worlds` adds the game catalog. Other groups require an explicit entry. To enable a subset or a custom group, supply `paths`, for example `"game": {"paths":["/card_handler/ToggleLock"]}`. A route entry overrides a group entry; duplicate explicit entries or overlapping groups fail startup. A route may select a named `backend` or an exact `upstream` URL. Backend origins cannot contain paths, queries or credentials. The adapter appends the registered path to the origin.

Normal routes default to protected transport and `response: "envelope"`. Setting `protected: false` is permitted only for discovery. Unknown paths are rejected; groups never act as wildcard prefixes. `/shared_secret/Exchange` is built in and cannot be overridden. It accepts the initial exchange and protected re-exchange.

### Per-backend TLS and partner identities

Use `backend_tls` to configure a separate client identity and trust bundle for each named backend:

```json
{
  "backends": {
    "platform": "https://platform.internal",
    "partner_a": "https://game.partner-a.example",
    "partner_b": "https://game.partner-b.example"
  },
  "backend_tls": {
    "partner_a": {
      "cert_file": "/certs/partner-a/client.crt",
      "key_file": "/certs/partner-a/client.key",
      "ca_file": "/certs/partner-a/ca.crt"
    },
    "partner_b": {
      "cert_file": "/certs/partner-b/client.crt",
      "key_file": "/certs/partner-b/client.key",
      "ca_file": "/certs/partner-b/ca.crt"
    }
  },
  "groups": {
    "account": {"backend": "platform"},
    "game": {"backend": "partner_a"}
  }
}
```

Each `backend_tls` entry requires an existing HTTPS backend and a `ca_file`. Supply both `cert_file` and `key_file` for mTLS; omit both for server-authenticated TLS without a client certificate. Invalid, incomplete or unreadable settings fail startup. Relative file paths resolve against `ROUTES_FILE`. Mount these files read-only into the adapter container and restart it after certificate renewal.

An explicit entry **replaces** the shared TLS identity and trust bundle. CA-only entries do not inherit a shared client certificate. Each configured backend has a separate HTTP transport and connection pool, even if two backend names point at the same origin. Redirects are never followed, and certificate-chain and hostname verification remain enabled.

Backends without an entry use the shared `BACKEND_*` environment configuration, or ordinary server-authenticated HTTPS with system roots if no shared configuration exists. Routes using a named `backend` select that backend's TLS settings. An exact `upstream` override uses the shared fallback, not the TLS identity of the group it overrides; use a named backend to select a partner certificate. Changing only a route's response mode retains its backend identity.

The session-service `MTLS_*` identity remains independent. Partner backend certificates identify our adapter to that partner's service; session-service certificates identify callers to our session service. These are separate trust relationships. The example registers two destinations for illustration; serving both partners' identical public paths still requires separate adapter configurations or infrastructure routing contexts, rather than duplicate exact routes in one configuration.

Backends receive the original decoded form bytes and a generated `X-Request-ID`. The adapter validates form encoding but does not enforce business field schemas. Backends return HTTP 200 with JSON; application errors belong in their envelope. Backend failures become HTTP-200 application envelopes: timeout code 6, DNS/dial failure code 25, and other backend/protocol failures code 14, with null `ret_data`. Protected routes sign and encrypt these envelopes as usual. HTTP 200 is intentional: the client otherwise classifies any HTTP 5xx as code 14 before reading the envelope. The adapter does not generate code 5. `response: "data"` wraps a JSON value in a success envelope; use `envelope` for business failures. No arbitrary client or backend response headers are forwarded.

Limits default to 1 MiB/request, 8 MiB/response, configurable from 256 bytes to 64 MiB. Header size is limited to 16 KiB. Public query strings are rejected. `backend_timeout` in route JSON sets the complete backend request deadline, including connection, response headers and body reads. It defaults to `"15s"`; accepted durations range from `"1ms"` to `"5m"`. For example, `"backend_timeout": "30s"`. There is no separate shorter response-header timeout; the TLS handshake retains a five-second limit. The adapter HTTP write deadline is the backend timeout plus 30 seconds. Session calls retain their five-second timeout. Infrastructure and client deadlines may be shorter, so keep these aligned. Restart adapters after changing the setting. There are no automatic application retries or token-local locks.

## Session service

| Variable | Default / requirement |
| --- | --- |
| `LISTEN_ADDR` | `:8443` |
| `SQLITE_PATH` | `/data/sessions.db` on local persistent storage |
| `STORAGE_KEY_FILE` | Required, exactly 32 random raw bytes, not hex/Base64 |
| `SESSION_TTL` | Inactivity timeout: `24h`, configurable from 1 second to 365 days; each successful lookup renews expiry |
| `MTLS_CERT_FILE`, `MTLS_KEY_FILE`, `MTLS_CA_FILE` | Required service identity and trusted client CA bundle |
| `IDENTITIES_FILE` | Required JSON map from certificate URI identity to permitted operations |
| `HEALTH_URL` | `https://localhost:8443/readyz` |
| `HEALTH_CERT_FILE`, `HEALTH_KEY_FILE` | Dedicated health-client identity; defaults to MTLS cert/key settings |
| `LOG_LEVEL`, `INSTANCE_ID` | `info`, `session-service` |

Each adapter certificate has exactly one URI SAN, registered in the policy. A CA signature alone is not authorization. Operations are `create`, `lookup`, `revoke`, `invalidate`, `replay`, `rate` and `health`; see `config/identities.demo.json`. Game-server identities must not have transport-context permissions. See [replay tracking](replay.md) for per-route `replay_guard` opt-in and session-service cache durability, TTL and size settings, [aggregate rate limits](rate-limits.md) for the disabled-by-default token quota, and [logging/analytics](analytics.md) for `LOG_SUMMARY_INTERVAL` and the optional monitoring overlay.

The policy is reread for every request; read/parse failures deny access. Removing an identity denies subsequent requests on existing connections too. For atomic policy updates, mount a directory: renaming a singly mounted host file can leave its old inode mounted. Certificates/CA bundles are loaded at startup and renewed by restarting the affected service.

Expired rows are purged at startup and every hour. Count, cleanup duration and database/WAL-size diagnostics go to stdout; manual compaction is documented in [operations](operations.md#manual-compaction-during-maintenance).

## Private session API

These are new restoration endpoints, not original APK APIs. Every call requires an authorized mTLS identity. Tokens are placed in JSON bodies rather than URLs.

| Endpoint | Request | Success |
| --- | --- | --- |
| `POST /v1/sessions` | `{"key":"<Base64 of 48 derived bytes>"}` | HTTP 201 context |
| `POST /v1/sessions/lookup` | `{"token":"<opaque token>"}` | HTTP 200 context |
| `POST /v1/sessions/revoke` | `{"token":"<opaque token>"}` | HTTP 204, idempotent |
| `GET /healthz` | None | HTTP 200 when authorized and alive |
| `GET /readyz` | None | HTTP 200 when authorized and SQLite is reachable |

A context contains `token`, Base64 `key`, UTC `created_at`, UTC `expires_at` and `generation` (currently 1). Private errors use `{"error":"<stable_code>"}`: malformed input 400, forbidden identity 403, unknown/expired/revoked context 404, store/policy unavailability 503. Unknown fields, trailing JSON and bodies over 4 KiB are rejected. TLS rejects absent or untrusted certificates before HTTP handling.

Adapters generate exchange keys; the service generates opaque tokens and stores derived contexts. Ephemeral exchange private keys never leave the adapter. Token, key, creation time and generation remain unchanged during lookup; expiry is extended to at least lookup time plus `SESSION_TTL`, with no absolute lifetime cap. Expired or revoked contexts cannot be renewed. Renewal is committed before lookup succeeds, and is persisted across restarts. This measures authorized session lookups, which occur before the adapter verifies request signatures; it is not an account-activity or PVID/OTP expiry policy. Re-exchange creates a different token. Authenticated renewal retires the predecessor atomically. Requests already holding a verified snapshot can finish.


## Platform-V discovery profile

`config/routes.platformv.json` forwards `/launcher/GetBaseInfo` to `https://accounts:8090` with `protected:false`, `response:"envelope"`, and `replay_guard:false`. It uses named platform backend mTLS credentials, leaving the public pre-session response unencrypted. `compose.platformv.yaml` mounts this route profile for both adapters and joins the external `blustone-platformv-internal` network. Create that network first and attach PV using its `compose.transport.yaml`. These overlays do not provision certificates. The demo defaults remain available without the overlay. This profile has no game destination. Use the world configuration below for gameplay.

### Intentionally unpublished account operations

The bundled `account` group excludes `/v2/account/BindSNS`, `/account/Unbind` and `/pv_account/register_push_token`: these operations are unimplemented by the Discord-only PV service. Guest linking uses the authenticated My Info/OAuth flow. Unknown paths are rejected before backend dispatch. Explicit custom `routes` or group `paths` can still register these paths; remove such entries from existing deployments as well. Restart/redeploy adapters with the updated configuration/catalog to apply the change.

## Routing multiple worlds

[Example route table](../config/routes.worlds.example.json) uses one adapter and one game catalog. Give each logical world its PV registry ID, an exact lowercase hostname and a named HTTPS backend with its own client identity. Replicas of one world share its ID. A hostname selects an origin. PV independently checks the world registered to the validator certificate.

1. Make the trusted gateway validate the incoming public hostname and overwrite the upstream HTTP `Host` with that exact name. Keep the adapter on the private network. When a CDN uses a fixed origin name, map the authenticated ingress metadata to configured names at the gateway. An arbitrary `X-Forwarded-Host` sent to Transport is ignored.
2. List platform-only names in `platform_hosts`. With host routing enabled, unknown hosts are rejected except for health probes. Only a hostname in `worlds` can dispatch the `game` group. The `worlds` table enables the game catalog automatically. Omit `groups.game` for all paths, or give it just a `paths` subset and optional `response`. There is no fallback game origin. Path overrides may set response shape or replay policy but cannot redirect game calls. Shared platform groups retain their own backends.
3. Enable `platform_login` only on the dedicated PV mTLS backend. Configure PV's `transport_identities` to accept that client certificate's URI. Login and guest registration carry the private family value. Each game gets only its world alias. The adapter discards any client-supplied `X-Blustone-Session`.
4. Grant the adapter's **session-service** identity the exact additional actions it needs, for example `binding:platform`, `binding:world:4` and `binding:world:7`. Each requires `lookup`. Grant platform access only to the trusted PV login adapter. Keep existing replay, rate and recovery grants. The session service reads policy on each call. A game server never needs access to the session service.

Protected renewal uses `POST /v1/sessions/renew` with the old token and newly negotiated key on the private API. Both `create` and `lookup` are required. A fresh exchange creates an unrelated family. Only authenticated renewal preserves it, with a new traffic key and token. If a guarded operation is pending, the exchange returns HTTP 503 without retiring its token. Retry the exchange after completion. An uncertain result still requires recovery. Each token retains independent rate and replay accounting. World ID separates guarded replies even for matching paths and replay scopes.

Run matching versions of the session service and adapters. Use a fresh Transport database for this release. Drain pending guarded requests before switching, and keep previous snapshots private. New clients must exchange keys and log in again. Player accounts and inventory live in separate databases. The sealed session record contains a 32-byte family alongside the 48-byte traffic key. Keep keys, aliases and lookup payloads out of logs. Only trusted adapters may receive them.

## Client address for PV supply times

Configure `client_ip` once at the top level of the adapter configuration.
When Transport accepts direct connections, the default `{"source":"socket"}`
uses the peer address. Public headers are ignored.

For Azure Front Door through Caddy, use the following example, replacing
the example IP with Caddy's actual stable address as seen by Transport.

```json
{
  "client_ip": {
    "source": "trusted_proxy",
    "header": "X-Azure-SocketIP",
    "trusted_proxies": ["172.19.0.5/32"]
  }
}
```

Allow only the immediate proxy's address or narrowly scoped CIDRs. At
the origin, restrict ingress to the intended Front Door instance and
verify its identity before passing [the Front Door socket IP](https://learn.microsoft.com/en-us/azure/frontdoor/front-door-http-headers-protocol)
to Transport. The proxy must supply a single authoritative value, replacing
any caller input. A shared proxy network with unrelated senders is unsafe.
For another gateway, use a single-address header that it overwrites.
Lists, ports, invalid IPs, private addresses and untrusted peers produce
no hint. Proxy mode never falls back to locating the proxy itself.

Transport creates a fresh `X-Blustone-Client-IP` only on protected mTLS
`platform_login` requests to `/v2/account/RegisterGuest` and
`/v2/account/Login`. Other routes and game worlds receive no hint. The
adapter never forwards a caller's own version of that internal header.
PV optionally estimates the player's time zone locally. This hint
does not authenticate a player or select their profile flag. Keep the
address out of request logs, metrics, traces and replay records.

## Game Chat adapter

Build COMMAND=websocket-adapter with CHAT_CONFIG pointing to the adapter
JSON supplied in Game-Chat/config. The session grants identify (PV) and
chat-key (trusted adapter) are independent read-only operations. Neither
refreshes session inactivity. Only the adapter needs key material. Configure
CHAT_QUEUE_ORIGIN, CHAT_QUEUE_CA, CHAT_QUEUE_CERT and CHAT_QUEUE_KEY on the
session service for rotation and revocation events. Keep public discovery
disabled until the client's upgrade token has a protected first hop.

## Native My Info browser adapter

Set `web_host` to a dedicated public account hostname without a port, distinct from every native host. Configure a protected `/pv_account/get_token` on the dedicated `platform_login` mTLS backend. Grant only the trusted platform adapter `web` and `binding:platform` alongside its native operations. Configure the corresponding PV service with `WEB_TRANSPORT_ENABLED=true`.

PV authorizes issuance using the native login family and OTP. Before returning a successful response the adapter registers a digest of the launch token against the current session using private `POST /v1/sessions/web`. The absolute lifetime comes from PV's `X-Blustone-Web-TTL` response header in seconds. The token itself is never used as a game credential. Only authenticated renewal moves the mapping to a successor. Neither a web lookup nor a page refresh extends native inactivity or browser elevation.

Route GET `/web/account` on the trusted account host to the adapter. The first browser to redeem a launch binds it to a random Secure, HttpOnly, host-only device proof. A copied URL before first use is still a bearer. Do not retain query strings or cookies in logs. With the grant cookie present route GET `/web-api/me` and POST `/web-api/{link,country,export,delete,logout}` on that host to the adapter. PV verifies the additional browser cookie and CSRF token. Only an allowlisted mTLS adapter can present `X-Blustone-Web-Session`. No game family or native credential is returned to the browser. Independent OAuth completion and recovery traffic stays on PV's public listener.
