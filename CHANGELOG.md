# Changelog

## v0.5.1 (2026-12-03)

Hardens the opt-in SQLite session store (#5). No API change; the in-memory default is untouched.

- The `sessions` table stores `sha256(session id)`, never the raw id. Files written by 0.5.0 are re-keyed once on open (tracked with `PRAGMA user_version`), so the upgrade signs nobody out.
- Expired rows are refused and deleted on read, and pruned when the store opens as well as every 10 minutes.
- Connections are opened and closed per call (0.5.0 leaked them to the garbage collector), with a 5-second busy timeout.
- Fixed a race where the first concurrent requests could each open their own store and hit "database is locked".
- README: how to enable it.

Enable: `SESSION_STORE_PATH=/data/<app>-sessions.db` (or `session_store_path=` on `AuthConfig`), pin `@v0.5.1`.

## v0.5.0 (2026-09-21)

- `SESSION_STORE_PATH`: an optional SQLite store, so sessions survive a redeploy.

## v0.4.0 (2026-09-21)

- `sso_auto_login` and sign-out-everywhere.

## v0.3.0 (2026-09-21)

- Fleet SSO mode.
