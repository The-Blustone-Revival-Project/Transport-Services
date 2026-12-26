# Protocol and compatibility

The implementation follows client-analysis-derived documentation. Original research inputs remain in the separate Online Services project; no client source is copied here.

## Implemented wire rules

- POST `/shared_secret/Exchange`: one URL-encoded `publicKey` containing unpadded Base64url P-384 SubjectPublicKeyInfo. Its prefix is `3076301006072a8648ce3d020106052b8104002203620004`, followed by 96 point-coordinate bytes.
- Exchange response: raw 120-byte public-key DER, signed over those raw bytes. `PV-AccessToken` and `PV-Signature` are response headers. Storage commits before the response is returned.
- P-384 ECDH yields a 48-byte shared secret, hashed with SHA-384 to obtain 48 derived bytes.
- AES-256-CBC uses derived bytes 0â€“31 as key and 32â€“47 as IV, with PKCS#7 padding. The fixed IV is a legacy compatibility requirement, not a recommendation for new protocols.
- Signatures are standard padded Base64 HMAC-SHA-384 using all 48 key bytes. Request MACs cover exact plaintext form bytes, excluding token, URL, method and headers.
- Protected bodies use `application/octet-stream`, `PV-AccessToken` and `PV-Signature`. Invalid signatures/padding share a generic response and never reach a backend.
- Responses are compressed, signed over compressed bytes, then encrypted. The client verifies before decompressing. Emitted codecs are `x-pv2-secure-v1` raw DEFLATE and `x-pv2-secure-v2` gzip. If neither is advertised, the response is encrypted uncompressed with no Content-Encoding. Bzip2 v3 output is not implemented.
- A ready client can protect a subsequent exchange form with its old context. Its new raw DER response is signed with the newly derived key.

`internal/protocol/testdata/vectors.json` contains independently calculated synthetic Python `cryptography`/`hashlib`/`hmac` vectors. They are not original captures. The code uses Go's standard cryptographic primitives.

## Restoration policies

- Tokens contain 32 random bytes encoded as unpadded Base64url. SQLite stores their SHA-256 hashes.
- Token/key identities remain immutable, generation 1. Default inactivity TTL is 24 hours; each successful lookup atomically renews expiry without an absolute age limit. Expired/revoked contexts remain rejected. A request already holding a valid snapshot may finish.
- Adapters fetch keys from the session service. A protected re-exchange on a [scoped adapter](configuration.md#routing-multiple-worlds) retires its predecessor in the same transaction that creates the successor. Unscoped legacy adapters keep separate tokens until expiry or revocation.
- Missing/invalid contexts return HTTP 401/application code 3. Invalid input uses HTTP 400/code 2 (`PV_INVALID_PARAM`); method, path and size errors retain HTTP 405/404/413 with code 2. Session unavailability uses HTTP 503/code 14. Internal adapter failures use HTTP 500/code 14.
- After request verification, backend failures return HTTP 200 with a normal protected application envelope: timeout/deadline (including body reads) code 6 (`PV_TIMEOUT`), DNS/dial failure code 25 (`PV_CANNOT_CONNECT_SERVER`), other backend failures code 14 (`PV_HTTP_STATUS_5XX`). The latter includes backend non-200 HTTP responses, TLS failures, interrupted responses, malformed JSON/envelopes and oversized bodies. `ret_data` is null. These mappings are restoration policy, not a claim about original server behavior.
- The adapter never generates code 5 (`PV_INVALID_RESPONSE`). Valid backend envelopes, including a backend-supplied code 5, remain unchanged. No business failure is automatically retried.
- Replay tracking is explicitly enabled per route, off by default. Guarded exact duplicates share one dispatch and a cached logical response; uncertain outcomes require authenticated recovery. This is restoration behavior, not a claim about the original server. See [replay tracking](replay.md). Player authorization and transactional mutation still belong to backends. Public ingress rate limits belong to infrastructure.

## Acceptance boundaries

Synthetic tests cover wire agreement, independent vectors, two-adapter sessions, TLS identity checks and persistence. Original APK acceptance has not been tested. Other historical formats, first-launch behavior, token-length assumptions, expiry recovery and full game/account integration remain acceptance items. The account service and its Player Credential Validation endpoint are outside this repository. The demo backend only returns synthetic echo data.

Go can retain copied strings/bytes in memory; clearing buffers is best effort, not guaranteed secure memory erasure. All log levels exclude credentials, key material and payloads. Storage mTLS and at-rest encryption do not modernize the legacy public wire protocol.

## Backend failure compatibility review

The existing recovered response classifier distinguishes HTTP status from application result. HTTP 200 preserves the stored PV code; HTTP 5xx returns 14 before JSON-body processing. The response-code getter decodes a transport-successful body and reads `result_code`. The JSON response transformer also copies this field into the response PV code. Neither path restricts it to endpoint business-code ranges. Timeout (6), cannot-connect (25) and HTTP-5xx (14) also exist as native transport outcomes. This supports sending these recognized values in an HTTP-200 application envelope without their being replaced by HTTP-status classification.

This review used the existing copied reconstructions `HttpResultClassifier.cpp`, `HttpResponseGetters.cpp`, `HttpJsonResponseTransform.cpp`, `HttpResponseJsonTransform.cpp`, `PVHTTPResult.cpp` and a representative card-lock callback in the separate API research project. No original binary was executed or modified. It establishes static parsing compatibility, not end-to-end UI acceptance. The recovered account-login callback reads portions of `ret_data` before its success check, so a universal null-data failure envelope still requires original-client testing on that operation. Launcher-specific codes 1001–1004 have classifier exceptions and are not used as generic failures.

Adapter tests verify that each generated failure code survives signing, encryption and decoding, with HTTP 200, no backend retry and no rewriting of valid business errors. Separate delayed-header and delayed-body tests verify timeout code 6. Exact error dialogs and recovery actions remain original-client acceptance items.
