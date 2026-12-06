# Docker verification

Verified on 6 December 2026 before version 1 release preparation.

## Environment

- Windows 11 Pro x64, WSL 2.7.3.0, Linux kernel 6.6.114.1-1.
- Docker Desktop 4.101.0, Docker Engine 29.10.1, Compose v5.8.1; Linux/amd64 containers.
- Docker application installed at `P:\Docker\Desktop`; WSL disk and container/image/volume data at `P:\Docker\wsl`.
- No VirtualBox changes, Windows reboot or changes to the existing JetArchive-Test WSL distribution were required.
- Application images built from `golang:1.27.4-bookworm`, with CGO disabled and scratch runtime images.

The installer was downloaded from Docker's official distribution endpoint and its Authenticode signature verified as valid for Docker Inc. Machine-local Docker files, generated credentials and database volumes are outside the Git repository.

## Container checks completed

- All five executable images built successfully: adapter, session service, synthetic backend, certificate generator and smoke client.
- Compose configuration validated; certificate generation, persistent-volume initialization and service health checks succeeded.
- The packaged smoke client exchanged keys through adapter A and made protected calls through B, then 12 concurrent calls through both.
- An independent local Python cryptography peer verified P-384/SHA-384 exchange, request signing/encryption, response signature/decryption/gzip and 48 concurrent calls through the running containers. Synthetic keys and tokens stayed in memory and were not printed.
- Tampered request signature rejected. Linux integration tests separately verify that tampered or unauthenticated requests never dispatch to a backend.
- Removing adapter A's identity from the runtime policy blocked A on its next lookup while B continued; restoring the original policy restored access.
- Stopping adapter A left adapter B usable.
- Restarting the session container retained the original token/key through SQLite persistence; the same protected request succeeded afterward.
- Stopping the backend produced a signed/encrypted HTTP-200 `PV_CANNOT_CONNECT_SERVER` result (25).
- Stopping the session service produced HTTP 503, unready status and retained adapter liveness. Recovery allowed the existing session to work again.
- A one-off session-service container using the existing volume and an incorrect 32-byte storage key refused startup. The regular service restarted successfully with its original key. The temporary wrong key was removed.
- Real session-service mTLS checks returned HTTP 200 for an authorized health identity and HTTP 403 for a CA-trusted but unregistered identity; no-client-certificate access failed TLS.
- Startup housekeeping emitted deletion count/duration and session-count/database/WAL-size diagnostics.
- Container logs contained none of the synthetic OTP, plaintext request, derived key or token used by the independent peer.
- Runtime inspection confirmed UID/GID 65532, read-only root filesystems, dropped capabilities, no-new-privileges, read-only configuration/credential mounts and no published session-service port. Only the SQLite data volume is writable on the session service.
- An unmounted final adapter image contained no project source or private-key files. Docker creates empty mountpoint placeholders in a running container; these are not baked-in credentials.
- The full Go suite passed under Linux with the race detector, followed by Linux `go vet`; Windows tests and vet also passed.

## Repeatable base commands

Run from the repository root on a Docker host. Generate credentials only for a fresh development setup; the generator refuses to overwrite existing credentials. Never replace the storage key while retaining its database.

```sh
docker compose config --quiet
docker compose --profile tools build
docker compose --profile tools run --rm certgen
docker compose up -d --wait --wait-timeout 75
docker compose --profile tools run --rm smoke-client

docker build --target build --build-arg COMMAND=adapter -t blustone-transport-test:local .
docker run --rm blustone-transport-test:local sh -c 'go test -race ./... && go vet ./...'

docker compose stop
```

The independent peer and fault-injection checks were local verification tooling, not a new runtime dependency. The checked-in Go integration suite covers cryptographic failures, identity revocation, outage behavior and persistence without needing that tooling.

## Remaining acceptance boundaries

These checks establish synthetic Docker packaging and transport behavior. They do not establish original APK acceptance, compatibility of null-data error envelopes with every client callback, full account/game behavior, production CDN behavior, production throughput or database high availability. The demo backend implements only `/demo/echo`; registering all API paths does not implement their business logic. Development certificates expire after seven days and are not production credentials.

The verification pass preceded release preparation; version 1.0.0 publication is tracked separately in the [release notes](releases/v1.0.0.md).
