# Changelog

## Unreleased

- Add the private-network Platform-V deployment profile with discovery envelope preservation and replay guard explicitly disabled before key exchange.
- Retain guarded guest registration and unguarded account login.
- Generate separate Natara/discovery development identities and test the published route profiles.

## 1.0.0 - 2026-12-06

First published Transport Services release.

- Public PV transport adapter with key exchange, signature verification, encryption and response compression.
- Shared mTLS session service backed by encrypted SQLite storage, sliding inactivity expiry and hourly housekeeping.
- Multiple adapters sharing sessions, independently revocable identities and lookup-only partner permissions.
- All 280 documented API paths registered: discovery forwarded to Platform-V, key exchange built in, remaining paths protected by default.
- Named backend groups, per-backend mTLS identities/trust bundles, configurable deadlines and preserved application errors.
- Metadata-only JSON logging, read-only non-root Docker images, development certificate tooling and smoke tests.
- Linux/amd64 Docker bundle, Linux/amd64 and Windows/amd64 executables, third-party license texts and SHA-256 checksums.

Docker and native verification passed. Original-client and full Platform-V/account/game integration acceptance continues after this release; fixes will be delivered as patches. See `docs/releases/v1.0.0.md`.
