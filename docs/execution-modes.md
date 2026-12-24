## Execution modes

Use one container with no command override for normal SQLite operation. The same image supports these Docker Compose command values.

| Command | API | Scheduled work |
|---|---|---|
| omitted or `["serve", "--with-workers"]` | yes | yes |
| `["serve"]` | yes | no |
| `["worker"]` | no | yes |

Use exactly one scheduler per database. If separating roles, pin the same image digest and settings. Keep SQLite on a single host with local storage. Do not mount SQLite across a network. Stop the old scheduler before starting another and avoid overlapping migrations. Split processes have separate connections and can encounter writer contention. Prefer combined mode for live service.

These commands apply to the **session-service** image. The stateless adapter remains API-only. Session housekeeping runs at startup and hourly, purging expired sessions, replay records and rate-limit entries. Only one cleanup pass runs at a time.

Both split modes require REPLAY_CACHE_DURABLE=true. The volatile replay map belongs to the API process and requires combined mode. Keep one session API owner. Worker-only needs the storage key, database and matching session, cache and rate settings. It never binds the session port or reads API TLS credentials. The health command targets the HTTPS listener and should only be used with an API role. The worker does not subscribe to external queue jobs.
