"""SESSION_STORE_PATH: sessions survive a "restart" (a fresh AuthConfig, or a new process, over the same file)."""
import hashlib
import sqlite3
import subprocess
import sys
import threading
import time
from datetime import timedelta
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from extensive_auth import AuthConfig, create_session, delete_session, get_session_email, get_session_name
from extensive_auth import session as session_mod
from extensive_auth.session import consume_oauth_state, store_oauth_state

REPO = Path(__file__).resolve().parents[1]


@pytest.fixture(autouse=True)
def _fresh_store_cache():
    """Each test starts like a freshly started process: no cached store objects."""
    session_mod._sqlite_stores.clear()
    yield
    session_mod._sqlite_stores.clear()


def _cfg(path: str) -> AuthConfig:
    return AuthConfig(google_client_id="id", google_client_secret="s", google_redirect_uri="http://t/cb",
                      session_secret="0" * 64, allowed_emails={"alice@example.com"}, cookie_name="t",
                      cookie_secure=False, session_store_path=path)


def _req(cfg, cookie):
    r = MagicMock(); r.cookies = {cfg.cookie_name: cookie}; return r


def _sid(cfg, cookie) -> str:
    return session_mod._serializer(cfg).loads(cookie)


def _rows(path: str) -> list[tuple]:
    with sqlite3.connect(path) as c:
        return c.execute("SELECT key, record, expires_at FROM sessions").fetchall()


def test_sessions_and_states_survive_a_new_config_over_the_same_file(tmp_path):
    path = str(tmp_path / "sessions.db")
    cfg1 = _cfg(path)
    cookie = create_session(cfg1, email="alice@example.com", name="Alice", picture="p")
    store_oauth_state(cfg1, "abc")

    session_mod._sqlite_stores.clear()  # "after the rebuild": nothing cached in memory
    cfg2 = _cfg(path)
    assert get_session_email(cfg2, _req(cfg2, cookie)) == "alice@example.com"
    assert get_session_name(cfg2, _req(cfg2, cookie)) == "Alice"
    assert consume_oauth_state(cfg2, "abc") is True
    assert consume_oauth_state(cfg2, "abc") is False  # single use
    delete_session(cfg2, _req(cfg2, cookie))
    assert get_session_email(_cfg(path), _req(cfg2, cookie)) is None


def test_session_survives_a_new_process_on_the_same_file(tmp_path):
    """A different Python process creates the session; this one reads it."""
    path = str(tmp_path / "sessions.db")
    script = (
        "import sys; sys.path.insert(0, sys.argv[2]);"
        "from extensive_auth import AuthConfig, create_session;"
        "cfg = AuthConfig(google_client_id='id', google_client_secret='s', google_redirect_uri='http://t/cb',"
        " session_secret='0'*64, allowed_emails={'alice@example.com'}, cookie_name='t', cookie_secure=False,"
        " session_store_path=sys.argv[1]);"
        "print(create_session(cfg, email='alice@example.com', name='Alice'))"
    )
    out = subprocess.run([sys.executable, "-c", script, path, str(REPO)], capture_output=True, text=True, check=True)
    cookie = out.stdout.strip()
    cfg = _cfg(path)
    assert get_session_email(cfg, _req(cfg, cookie)) == "alice@example.com"
    assert get_session_name(cfg, _req(cfg, cookie)) == "Alice"


def test_the_file_holds_a_hash_of_the_session_id_never_the_raw_id(tmp_path):
    path = str(tmp_path / "sessions.db")
    cfg = _cfg(path)
    cookie = create_session(cfg, email="alice@example.com")
    sid = _sid(cfg, cookie)
    keys = [k for k, _, _ in _rows(path)]
    assert keys == [hashlib.sha256(sid.encode()).hexdigest()]
    raw = b"".join(p.read_bytes() for p in tmp_path.iterdir() if p.is_file())
    assert sid.encode() not in raw
    assert cookie.encode() not in raw


def test_rows_written_by_0_5_0_are_rekeyed_so_upgrading_signs_nobody_out(tmp_path):
    path = str(tmp_path / "sessions.db")
    with sqlite3.connect(path) as c:  # exactly what 0.5.0 wrote: raw keys, user_version 0
        c.execute("CREATE TABLE sessions (key TEXT PRIMARY KEY, record TEXT NOT NULL, expires_at REAL NOT NULL)")
        c.execute("INSERT INTO sessions VALUES (?, ?, ?)",
                  ("legacy-sid", '{"email": "alice@example.com", "picture": "", "name": "Alice"}', time.time() + 3600))
    cfg = _cfg(path)
    cookie = session_mod._serializer(cfg).dumps("legacy-sid")
    assert get_session_email(cfg, _req(cfg, cookie)) == "alice@example.com"
    assert [k for k, _, _ in _rows(path)] == [hashlib.sha256(b"legacy-sid").hexdigest()]
    # Re-keying happens once: opening the file again doesn't hash the hash.
    session_mod._sqlite_stores.clear()
    assert get_session_email(_cfg(path), _req(cfg, cookie)) == "alice@example.com"


def test_expired_sqlite_session_is_refused_and_its_row_removed(tmp_path):
    path = str(tmp_path / "sessions.db")
    cfg = _cfg(path)
    cfg.session_ttl = timedelta(seconds=-1)
    cookie = create_session(cfg, email="alice@example.com")
    assert get_session_email(cfg, _req(cfg, cookie)) is None
    assert _rows(path) == []


def test_expired_rows_are_pruned_when_the_store_opens(tmp_path):
    path = str(tmp_path / "sessions.db")
    cfg = _cfg(path)
    cfg.session_ttl = timedelta(seconds=-1)
    create_session(cfg, email="alice@example.com")
    cfg.session_ttl = timedelta(days=1)
    keep = create_session(cfg, email="alice@example.com")
    assert len(_rows(path)) == 2
    session_mod._sqlite_stores.clear()  # restart
    cfg2 = _cfg(path)
    assert get_session_email(cfg2, _req(cfg2, keep)) == "alice@example.com"
    assert len(_rows(path)) == 1


def test_logout_deletes_the_row(tmp_path):
    path = str(tmp_path / "sessions.db")
    cfg = _cfg(path)
    a = create_session(cfg, email="alice@example.com")
    b = create_session(cfg, email="alice@example.com")
    assert len(_rows(path)) == 2
    delete_session(cfg, _req(cfg, a))
    assert len(_rows(path)) == 1
    assert get_session_email(cfg, _req(cfg, a)) is None
    assert get_session_email(cfg, _req(cfg, b)) == "alice@example.com"


@pytest.mark.parametrize("mangle", [
    lambda c: c[:-2] + ("AA" if not c.endswith("AA") else "BB"),  # signature broken
    lambda c: "x" + c,                                            # payload changed
    lambda c: "",                                                 # empty
])
def test_a_tampered_cookie_is_rejected(tmp_path, mangle):
    path = str(tmp_path / "sessions.db")
    cfg = _cfg(path)
    cookie = create_session(cfg, email="alice@example.com")
    assert get_session_email(cfg, _req(cfg, mangle(cookie))) is None
    assert get_session_name(cfg, _req(cfg, mangle(cookie))) == ""


def test_the_hash_itself_is_not_a_valid_cookie(tmp_path):
    """Someone holding the sessions file can't sign the hash (no secret) nor use it as a sid."""
    path = str(tmp_path / "sessions.db")
    cfg = _cfg(path)
    create_session(cfg, email="alice@example.com")
    (key, _, _), = _rows(path)
    forged = session_mod._serializer(cfg).dumps(key)  # even WITH the secret, the hash isn't the sid
    assert get_session_email(cfg, _req(cfg, forged)) is None


def test_threads_can_share_the_store(tmp_path):
    path = str(tmp_path / "sessions.db")
    cfg = _cfg(path)
    errors: list[BaseException] = []

    def work():
        try:
            for _ in range(20):
                cookie = create_session(cfg, email="alice@example.com")
                assert get_session_email(cfg, _req(cfg, cookie)) == "alice@example.com"
                delete_session(cfg, _req(cfg, cookie))
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=work) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == []
    assert _rows(path) == []


def test_the_file_is_in_wal_mode(tmp_path):
    path = str(tmp_path / "sessions.db")
    create_session(_cfg(path), email="alice@example.com")
    with sqlite3.connect(path) as c:
        assert c.execute("PRAGMA journal_mode").fetchone()[0] == "wal"


def test_default_store_is_still_the_in_memory_dict(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    cfg = _cfg("")
    cookie = create_session(cfg, email="alice@example.com")
    sid = _sid(cfg, cookie)
    assert cfg._sessions[sid]["email"] == "alice@example.com"  # raw sid in the dict, as before
    assert get_session_email(cfg, _req(cfg, cookie)) == "alice@example.com"
    assert session_mod._sqlite_stores == {}
    assert list(tmp_path.iterdir()) == []  # no file anywhere
    # ...and a "restart" (new config) forgets it, exactly as before.
    assert get_session_email(_cfg(""), _req(cfg, cookie)) is None


def test_from_env_reads_session_store_path(monkeypatch, tmp_path):
    for k in ("GOOGLE_CLIENT_ID", "GOOGLE_CLIENT_SECRET", "GOOGLE_REDIRECT_URI", "SESSION_SECRET"):
        monkeypatch.setenv(k, "x" * 40)
    monkeypatch.setenv("ALLOWED_EMAILS", "a@example.com")
    monkeypatch.setenv("SESSION_STORE_PATH", str(tmp_path / "s.db"))
    assert AuthConfig.from_env().session_store_path.endswith("s.db")


def test_from_env_without_session_store_path_stays_in_memory(monkeypatch):
    for k in ("GOOGLE_CLIENT_ID", "GOOGLE_CLIENT_SECRET", "GOOGLE_REDIRECT_URI", "SESSION_SECRET"):
        monkeypatch.setenv(k, "x" * 40)
    monkeypatch.setenv("ALLOWED_EMAILS", "a@example.com")
    monkeypatch.delenv("SESSION_STORE_PATH", raising=False)
    assert AuthConfig.from_env().session_store_path == ""
