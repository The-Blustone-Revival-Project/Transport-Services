# Aggregate access-token rate limits

Rate limiting is **disabled by default**. The session service owns one rolling quota per access token across every adapter, destination and API route. Requests must first pass transport signature verification. Invalid signatures, unknown routes, discovery and fresh unprotected key exchange are not counted. Protected re-exchange and replay cache hits do count. Recovery-only contexts receive authenticated code 3 even when their quota is exhausted.

| Session-service setting | Default | Meaning |
| --- | --- | --- |
| `RATE_LIMIT_ENABLED` | `false` | Enable enforcement. Disabled mode performs no counter writes or rate RPCs. Request logs remain available for analysis. |
| `RATE_LIMIT_REQUESTS` | `100` | Maximum admitted requests in one rolling window; 1–100,000. This disabled placeholder is not a measured recommendation. |
| `RATE_LIMIT_WINDOW` | `1m` | Rolling interval, one second through one hour. |
| `RATE_LIMIT_RESULT_CODE` | `26` | Authenticated HTTP 200 result on rejection. Supported: 26, 6 or 14. |

The window is `(now-window, now]` using the session service's clock at millisecond precision, not fixed wall-clock buckets. Rejections consume no additional quota and do not extend the retry deadline. Requests are rejected immediately rather than queued. Counts are committed atomically in SQLite and survive normal service restarts. Expired samples are deleted during admission and existing hourly/startup housekeeping. Keep the session-service clock synchronized. Rate policy loads at startup; changing it requires restarting that service.

Adapter identities require the private mTLS `rate` operation when enforcement is enabled. Missing permission or an unavailable rate service blocks dispatch and produces an authenticated server-error response; it does not invalidate the session. Deploy updated adapters before enabling the policy. Limits apply to possession of a valid transport context; public infrastructure still owns pre-authentication/IP limits.

Code 26 is `PV_ALREADY_REQUESTED`. It is a candidate quiet refusal, not proven client backoff: the inspected client has no established cooldown behavior for this response. Keep enforcement off until observations justify thresholds and its user-facing behavior has been accepted. Codes 6/14 instead use existing generic error handling; none supplies a verified client retry-after protocol.

Denied requests are not sent to the backend and are not recorded as completed replay operations. An existing replay record is preserved, so a later admitted retry can retrieve its original response. This is aggregate request admission, not a replacement for replay protection, transactional game rules or player authorization.
