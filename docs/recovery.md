# Authenticated recovery

`POST /v1/sessions/invalidate` accepts `{"token":"<opaque token>"}` and returns HTTP 204. It requires the explicit mTLS policy operation `invalidate`. Unknown/already invalidated/revoked tokens are idempotent no-ops. The demonstration adapter identities explicitly have this permission; production identities must be configured deliberately.

Invalidation retains the transport key and existing expiry, but marks the context `recovery_required: true`. Updated adapters verify subsequent protected requests, block backend dispatch and return HTTP 200 with a signed, encrypted `{"result_code":3,"ret_data":null}`. Protected re-exchange with that context receives the same error. Fresh unprotected exchange can create an independent context. Requests already holding an active snapshot may finish; invalidation does not cancel dispatched operations.

Recovery-only lookups do not extend expiry. Hard revocation remains separate: it immediately denies key lookup and returns the existing HTTP 401 behavior. Invalidation cannot recover a hard-revoked or expired key.

Deploy updated adapters everywhere before enabling invalidation permissions. Older adapters do not understand the new context flag. The existing SQLite integer `revoked` column now represents 0 active, 1 hard revoked and 2 recovery-only; no table migration is needed. Rolling back the session service makes state 2 unavailable rather than active.

BlueStacks testing on 2026-12-12 established that HTTP 401 at login gives Error 13 and repeats login without re-exchange. A protected code 3 at login shows session expiry (displayed as 2005 by that account path) and Exit closes the app. Active gameplay handling and complete reconciliation after a successful fresh login remain acceptance boundaries. The authoritative local test report is `D:/platformv/reports/client-recovery-2026-12-12.md`.

This mechanism supplies recovery. [Opt-in replay tracking](replay.md) uses it when a guarded operation has an uncertain outcome. Ordinary valid backend business rejections are cached as completed responses and do not automatically invalidate a context.
