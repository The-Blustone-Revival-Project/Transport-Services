# Blustone Transport

Public protocol adapters and shared transport-session infrastructure for Blustone's restored online services.

## Architecture baseline

- Implement the client-compatible key exchange and protected request/response protocol.
- Keep transport authentication separate from player authentication.
- Support multiple adapters using a shared token-to-key session store without requiring sticky sessions.
- Require mutual TLS and per-adapter authorization for shared-store access. Game services have no direct access to transport keys.
- Route decoded requests to account, purchase and game services; preserve the public client's expected response framing.
- Delegate PVID/OTP validation to the centralized account service's private Player Credential Validation endpoint.

The protocol and architecture reference is [Online Services documentation v0.1.0](https://github.com/The-Blustone-Revival-Project/Online-Services/releases/tag/v0.1.0). The documentation distinguishes analyzed client behavior, restoration design choices and incomplete contracts.

## Project status

Repository initialized. Implementation language, dependencies, storage technology and deployment configuration have not yet been selected. No transport implementation is included in this initial commit.

Do not commit private keys, certificates containing private key material, access tokens, production credentials or captured player data. Use synthetic credentials and fixtures for development.
