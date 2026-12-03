"""Cookie-based session management.

The cookie value is the signed (itsdangerous URLSafeSerializer) session id.
Records live in a **store** chosen per AuthConfig:

- the default is a process-local dict (``cfg._sessions``) — fine for a
  single-worker uvicorn app, but a rebuild forgets every session;
- set ``session_store_path`` (env ``SESSION_STORE_PATH``, e.g.
  ``/data/extensive-sso-sessions.db``) and records live in a tiny SQLite
  table instead, so they survive restarts and redeploys. The fleet SSO uses
  this: without it every SSO rebuild put the Google chooser back in front of
  everyone. The table holds sha256(session id), never the raw id; expired
  rows are refused on read and pruned; logout deletes the row.

Multi-worker setups can share the SQLite store; the public API is the same.
"""
import hashlib
import json
import logging
import secrets
import sqlite3
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi import Request
from itsdangerous import BadSignature, URLSafeSerializer

from extensive_auth.config import AuthConfig

log = logging.getLogger("extensive_auth")


def _now_utc() -> datetime:
    return datetime.now(timezone.utc)


def _serializer(cfg: AuthConfig) -> URLSafeSerializer:
    return URLSafeSerializer(cfg.session_secret, salt=cfg.session_salt)


# ---------------------------------------------------------------------------
# Stores
# ---------------------------------------------------------------------------


class _MemoryStore:
    """Wraps cfg._sessions so tests (and old code) can still reach into the dict."""

    def __init__(self, d: dict) -> None:
        self._d = d

    def get(self, key: str) -> dict | None:
        return self._d.get(key)

    def put(self, key: str, record: dict) -> None:
        self._d[key] = record

    def delete(self, key: str) -> None:
        self._d.pop(key, None)


class _SqliteStore:
    """One table, records as JSON, expiry as an epoch column for cheap pruning.

    Keys are stored as ``sha256(key)`` hex, never raw: the session id is a
    bearer secret (its signed form is the cookie), so a copied or backed-up
    sessions file must not be enough to sign in as anyone. Rows written by
    0.5.0 (raw keys) are re-keyed once on open, so upgrading signs nobody out.

    Every call opens its own short-lived connection (WAL, 5 s busy timeout)
    under a per-store lock, so it is safe from uvicorn's event loop, from the
    threadpool FastAPI runs sync endpoints on, and from a second process.
    """

    _SCHEMA_VERSION = 1  # PRAGMA user_version: 0 = raw keys (0.5.0), 1 = hashed keys

    def __init__(self, path: str) -> None:
        self.path = path
        self._lock = threading.Lock()
        self._last_prune = 0.0
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        with self._lock, self._tx() as c:
            if c.execute("PRAGMA journal_mode").fetchone()[0].lower() != "wal":
                c.execute("PRAGMA journal_mode = WAL")  # persistent: only the first open switches it
            c.execute("CREATE TABLE IF NOT EXISTS sessions (key TEXT PRIMARY KEY, record TEXT NOT NULL, expires_at REAL NOT NULL)")
            c.execute("CREATE INDEX IF NOT EXISTS sessions_expires_at ON sessions (expires_at)")
            if c.execute("PRAGMA user_version").fetchone()[0] < self._SCHEMA_VERSION:
                self._rekey_raw_rows(c)
                c.execute(f"PRAGMA user_version = {self._SCHEMA_VERSION}")
            self._prune(c)

    @staticmethod
    def _hash(key: str) -> str:
        return hashlib.sha256(key.encode("utf-8")).hexdigest()

    @contextmanager
    def _tx(self):
        conn = sqlite3.connect(self.path, timeout=5, check_same_thread=False)
        try:
            conn.execute("PRAGMA busy_timeout = 5000")
            yield conn
            conn.commit()
        except BaseException:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _rekey_raw_rows(self, c: sqlite3.Connection) -> None:
        for key, record, expires_at in c.execute("SELECT key, record, expires_at FROM sessions").fetchall():
            c.execute("DELETE FROM sessions WHERE key = ?", (key,))
            c.execute("INSERT OR REPLACE INTO sessions (key, record, expires_at) VALUES (?, ?, ?)",
                      (self._hash(key), record, expires_at))

    def _prune(self, c: sqlite3.Connection) -> None:
        c.execute("DELETE FROM sessions WHERE expires_at < ?", (time.time(),))
        self._last_prune = time.time()

    def get(self, key: str) -> dict | None:
        hkey = self._hash(key)
        with self._lock, self._tx() as c:
            row = c.execute("SELECT record, expires_at FROM sessions WHERE key = ?", (hkey,)).fetchone()
            if row and row[1] < time.time():  # expired: refuse it and drop the row
                c.execute("DELETE FROM sessions WHERE key = ?", (hkey,))
                row = None
        if not row:
            return None
        record = json.loads(row[0])
        record["expires_at"] = datetime.fromtimestamp(row[1], tz=timezone.utc)
        return record

    def put(self, key: str, record: dict) -> None:
        exp: datetime = record["expires_at"]
        body = {k: v for k, v in record.items() if k != "expires_at"}
        with self._lock, self._tx() as c:
            c.execute("INSERT OR REPLACE INTO sessions (key, record, expires_at) VALUES (?, ?, ?)",
                      (self._hash(key), json.dumps(body), exp.timestamp()))
            if time.time() - self._last_prune > 600:
                self._prune(c)

    def delete(self, key: str) -> None:
        with self._lock, self._tx() as c:
            c.execute("DELETE FROM sessions WHERE key = ?", (self._hash(key),))


_sqlite_stores: dict[str, _SqliteStore] = {}
_sqlite_stores_lock = threading.Lock()


def _store(cfg: AuthConfig):
    path = getattr(cfg, "session_store_path", "") or ""
    if not path:
        return _MemoryStore(cfg._sessions)
    store = _sqlite_stores.get(path)
    if store is None:
        # One store (and one lock) per file, even when the first requests race.
        with _sqlite_stores_lock:
            store = _sqlite_stores.get(path)
            if store is None:
                store = _sqlite_stores[path] = _SqliteStore(path)
                log.info("[extensive_auth] sessions persisted in %s", path)
    return store


# ---------------------------------------------------------------------------
# Reading the current request's session
# ---------------------------------------------------------------------------


def _decode_sid(cfg: AuthConfig, request: Request) -> str | None:
    raw = request.cookies.get(cfg.cookie_name)
    if not raw:
        return None
    try:
        sid = _serializer(cfg).loads(raw)
    except BadSignature:
        return None
    if not isinstance(sid, str):
        return None
    return sid


def _live_record(cfg: AuthConfig, sid: str) -> dict | None:
    store = _store(cfg)
    record = store.get(sid)
    if not record:
        return None
    if _now_utc() > record["expires_at"]:
        store.delete(sid)
        return None
    return record


def get_session_email(cfg: AuthConfig, request: Request) -> str | None:
    """Return the authenticated email for this request, or None."""
    sid = _decode_sid(cfg, request)
    if sid is None:
        return None
    record = _live_record(cfg, sid)
    return record["email"] if record else None


def get_session_name(cfg: AuthConfig, request: Request) -> str:
    """Return the display name Google (or the SSO) gave for this session, or ''."""
    sid = _decode_sid(cfg, request)
    if sid is None:
        return ""
    record = _live_record(cfg, sid)
    return (record or {}).get("name", "")


def get_session_picture(cfg: AuthConfig, request: Request) -> str:
    """Return the Google profile picture URL for this session, or ''."""
    sid = _decode_sid(cfg, request)
    if sid is None:
        return ""
    record = _live_record(cfg, sid)
    return (record or {}).get("picture", "")


# ---------------------------------------------------------------------------
# Mutating the session store
# ---------------------------------------------------------------------------


def create_session(cfg: AuthConfig, *, email: str, picture: str = "", name: str = "") -> str:
    """Insert a new session and return the *signed* cookie value."""
    sid = secrets.token_urlsafe(32)
    _store(cfg).put(sid, {
        "email": email,
        "picture": picture,
        "name": name,
        "expires_at": _now_utc() + cfg.session_ttl,
    })
    return _serializer(cfg).dumps(sid)


def delete_session(cfg: AuthConfig, request: Request) -> None:
    """Remove the session associated with the current request cookie."""
    sid = _decode_sid(cfg, request)
    if sid is not None:
        _store(cfg).delete(sid)


# ---------------------------------------------------------------------------
# OAuth state (separate namespace from session ids)
# ---------------------------------------------------------------------------
# State tokens for the OAuth /start → /callback handshake live in the same
# store but with a "_oauth_state:" prefix so they can't collide with session
# ids. Bug-fix history note: in earlier extensive-lpc code the start path
# stored under the prefixed key but the callback looked up the bare key,
# causing 100% callback failure (cf. extensive-lpc PR #6). Both helpers
# below use the prefixed key.

_STATE_PREFIX = "_oauth_state:"


def store_oauth_state(cfg: AuthConfig, state: str, *, ttl_minutes: int = 10) -> None:
    _store(cfg).put(_STATE_PREFIX + state, {
        "expires_at": _now_utc() + timedelta(minutes=ttl_minutes),
    })


def consume_oauth_state(cfg: AuthConfig, state: str) -> bool:
    """Validate + remove a state token. Returns True if it was valid."""
    key = _STATE_PREFIX + state
    store = _store(cfg)
    record = store.get(key)
    if not record:
        return False
    store.delete(key)
    return _now_utc() <= record["expires_at"]
