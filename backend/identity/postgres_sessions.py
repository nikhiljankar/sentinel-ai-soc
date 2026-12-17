"""Shared browser sessions on a dedicated, TLS-verified PostgreSQL connection."""

from hashlib import sha256
import json
from pathlib import Path
import re
import secrets

from cryptography.fernet import Fernet

from backend.database.postgres import PostgresBackend, PostgresConfig
from backend.identity.browser_sessions import (
    BrowserSession, IDLE_LIFETIME, MAX_LIFETIME, MAX_SESSIONS, validate_session,
)

_TABLE = "sentinel_browser.sessions"
_COOKIE = re.compile(r"[A-Za-z0-9_-]{43}")


def _digest(cookie):
    if isinstance(cookie, str) and _COOKIE.fullmatch(cookie):
        return sha256(cookie.encode("ascii")).hexdigest()
    return None


class PostgresBrowserSessions:
    def __init__(self, backend, cipher):
        self.backend = backend
        self.cipher = cipher

    @classmethod
    def from_environment(cls, env):
        dsn = Path(env["SENTINEL_BFF_POSTGRES_DSN_FILE"]).read_text(encoding="utf-8").strip()
        ca = env["SENTINEL_BFF_POSTGRES_TLS_CA"]
        if not dsn or not ca:
            raise ValueError("Browser sessions require verified PostgreSQL configuration")
        cipher = Fernet(Path(env["SENTINEL_BFF_ENCRYPTION_KEY_FILE"]).read_bytes().strip())
        return cls(PostgresBackend(PostgresConfig(dsn=dsn, tls_ca_file=ca)), cipher)

    def create(self, token, tenant, lifetime, previous=None):
        validate_session(token, lifetime)
        cookie = secrets.token_urlsafe(32)
        digest = _digest(cookie)
        csrf = secrets.token_urlsafe(32)
        payload = self.cipher.encrypt(json.dumps([digest, token, tenant, csrf]).encode())
        previous_digest = _digest(previous)
        ttl = min(lifetime, MAX_LIFETIME)
        with self.backend.transaction() as connection:
            connection.execute("SELECT pg_advisory_xact_lock(718527403129607281)")
            connection.execute(f"DELETE FROM {_TABLE} WHERE idle_until <= statement_timestamp() "
                               "OR expires_at <= statement_timestamp() OR id_hash = ?", (previous_digest,))
            if connection.execute(f"SELECT count(*) FROM {_TABLE}").fetchone()[0] >= MAX_SESSIONS:
                raise RuntimeError("Browser session capacity reached")
            row = connection.execute(f"""
                INSERT INTO {_TABLE}(id_hash, payload, expires_at, idle_until)
                VALUES (?, ?, statement_timestamp() + ? * interval '1 second',
                              statement_timestamp() + ? * interval '1 second')
                RETURNING extract(epoch FROM expires_at)
            """, (digest, payload, ttl, min(ttl, IDLE_LIFETIME))).fetchone()
        return cookie, BrowserSession(token, tenant, csrf, float(row[0]))

    def get(self, cookie):
        digest = _digest(cookie)
        if digest is None:
            return None
        with self.backend.transaction() as connection:
            row = connection.execute(f"""
                UPDATE {_TABLE} SET idle_until = least(expires_at, statement_timestamp() + ? * interval '1 second')
                WHERE id_hash = ? AND idle_until > statement_timestamp() AND expires_at > statement_timestamp()
                RETURNING payload, extract(epoch FROM expires_at)
            """, (IDLE_LIFETIME, digest)).fetchone()
            if row is None:
                return None
            stored_digest, token, tenant, csrf = json.loads(self.cipher.decrypt(bytes(row[0])))
            if stored_digest != digest:
                raise ValueError("Browser session identity mismatch")
        return BrowserSession(token, tenant, csrf, float(row[1]))

    def remove(self, cookie):
        digest = _digest(cookie)
        if digest is not None:
            with self.backend.transaction() as connection:
                connection.execute(f"DELETE FROM {_TABLE} WHERE id_hash = ?", (digest,))
