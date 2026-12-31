"""Accounts and OAuth persistence for the Reliable Gate MCP server (v0.5).

v0.5 makes the server multi-user. Up to v0.4 there was exactly one
sign-in account (the owner, from two environment variables), and the
OAuth server kept registered clients and tokens in memory, so a
restart forced every client to register and sign in again. This
module adds one SQLite store (on the same persistent volume as the
Vault) holding:

- ``users``: real accounts. Passwords are stored only as salted
  scrypt hashes (stdlib ``hashlib.scrypt``), never in clear text.
  Each user has an immutable ``subject``, the identity every vault
  record, share and hold is stamped with. Self-serve users get a
  random subject (``u_<hex>``), so a username never doubles as an
  owner key.
- Seeded accounts: the owner (from ``RELIABLE_GATE_OWNER_*``) keeps
  ``subject = owner username``, exactly as v0.4 stamped the owner's
  records, so no data migration is needed. A reviewer account (from
  ``RELIABLE_GATE_REVIEWER_*``) is seeded the same way, for directory
  review. Seeded accounts cannot be deleted through the self-serve
  deletion page; their passwords follow the environment on every
  start.
- ``oauth_clients``: Dynamic Client Registration results, so a
  client such as ChatGPT that registers once per connection keeps a
  valid ``client_id`` across restarts and deploys. Client secrets
  are stored by SHA-256 hash only (v0.5.1). A client nobody ever
  signed in through is removed after ``UNUSED_CLIENT_TTL_SECONDS``.
- ``access_tokens`` / ``refresh_tokens``: stored by SHA-256 hash of
  the token string, never the token itself, so a copy of the
  database does not hand out working tokens. Every token descended
  from one sign-in shares a ``family``. Using a rotated-out refresh
  token again means a copy exists somewhere, so it ends the whole
  family (v0.5.1).

Authorization codes and in-flight sign-in state stay in memory: they
live for ten minutes, and losing one only means retrying a sign-in.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
import sqlite3
import threading
import time
import uuid

# scrypt parameters (RFC 7914). n=2**14, r=8, p=1 is the commonly
# recommended interactive-login setting and needs 16 MiB of memory
# per hash, which fits the 256 MB machine comfortably.
_SCRYPT_N = 2 ** 14
_SCRYPT_R = 8
_SCRYPT_P = 1
_SCRYPT_DKLEN = 32

USERNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{2,31}$")
MIN_PASSWORD_LENGTH = 10
MAX_PASSWORD_LENGTH = 256
UNUSED_CLIENT_TTL_SECONDS = 90 * 24 * 3600
# A client whose connection drops mid-refresh retries with the old
# token. Within this window that is refused, as always, but does not
# end the sign-in.
REFRESH_RETRY_SECONDS = 60
_HASHED = "sha256:"


class AccountError(ValueError):
    """A sign-up or account request the store refuses (bad username,
    weak password, taken username, user cap reached)."""


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode("utf-8"), salt=salt,
                            n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P,
                            dklen=_SCRYPT_DKLEN)
    return "scrypt${}${}${}${}${}".format(
        _SCRYPT_N, _SCRYPT_R, _SCRYPT_P,
        base64.b64encode(salt).decode(), base64.b64encode(digest).decode())


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, n, r, p, salt_b64, hash_b64 = stored.split("$")
        if scheme != "scrypt":
            return False
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(hash_b64)
        digest = hashlib.scrypt(password.encode("utf-8"), salt=salt,
                                n=int(n), r=int(r), p=int(p),
                                dklen=len(expected))
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(digest, expected)


# Verifying against this when the username does not exist keeps an
# unknown username and a wrong password on the same (slow) path.
_DUMMY_HASH = hash_password(secrets.token_urlsafe(16))


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def hash_client_secret(info_json: str) -> str:
    """The client record with its secret replaced by a hash. The
    secret is 256 random bits, so a plain SHA-256 is enough."""
    info = json.loads(info_json)
    secret = info.get("client_secret")
    if not secret or secret.startswith(_HASHED):
        return info_json
    info["client_secret"] = _HASHED + token_hash(secret)
    return json.dumps(info)


def client_secret_matches(presented: str, stored: str) -> bool:
    return hmac.compare_digest(_HASHED + token_hash(presented), stored)


def check_new_credentials(username: str, password: str) -> None:
    if not USERNAME_RE.match(username or ""):
        raise AccountError(
            "Username must be 3-32 characters: letters, digits, '.', "
            "'_' or '-', starting with a letter or digit.")
    if not (MIN_PASSWORD_LENGTH <= len(password or "")
            <= MAX_PASSWORD_LENGTH):
        raise AccountError(
            f"Password must be {MIN_PASSWORD_LENGTH}-"
            f"{MAX_PASSWORD_LENGTH} characters long.")
    if password.lower() == username.lower():
        raise AccountError("Password must not be the same as the "
                           "username.")


class AccountStore:
    """SQLite-backed users, OAuth clients and tokens (thread-safe)."""

    def __init__(self, path: str):
        self.path = path
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        # Overwrite deleted content, so replaced secrets do not linger
        # in the file's free pages.
        self._conn.execute("PRAGMA secure_delete = ON")
        with self._lock, self._conn:
            self._conn.executescript(
                "CREATE TABLE IF NOT EXISTS users ("
                " subject TEXT PRIMARY KEY,"
                " username TEXT NOT NULL UNIQUE COLLATE NOCASE,"
                " password_hash TEXT NOT NULL,"
                " kind TEXT NOT NULL DEFAULT 'user',"  # user|owner|reviewer
                " created_at REAL NOT NULL);"
                "CREATE TABLE IF NOT EXISTS oauth_clients ("
                " client_id TEXT PRIMARY KEY,"
                " info_json TEXT NOT NULL,"
                " created_at REAL NOT NULL);"
                "CREATE TABLE IF NOT EXISTS access_tokens ("
                " token_hash TEXT PRIMARY KEY,"
                " client_id TEXT NOT NULL, subject TEXT,"
                " scopes TEXT NOT NULL, resource TEXT,"
                " expires_at INTEGER, refresh_hash TEXT);"
                "CREATE TABLE IF NOT EXISTS refresh_tokens ("
                " token_hash TEXT PRIMARY KEY,"
                " client_id TEXT NOT NULL, subject TEXT,"
                " scopes TEXT NOT NULL, resource TEXT,"
                " expires_at INTEGER, access_hash TEXT);"
                "CREATE INDEX IF NOT EXISTS idx_access_subject"
                " ON access_tokens (subject);"
                "CREATE INDEX IF NOT EXISTS idx_refresh_subject"
                " ON refresh_tokens (subject);"
                "CREATE TABLE IF NOT EXISTS used_refresh_tokens ("
                " token_hash TEXT PRIMARY KEY, family TEXT NOT NULL,"
                " used_at REAL NOT NULL, expires_at INTEGER);")
            self._upgrade()

    def _upgrade(self) -> None:
        """Bring a v0.5.0 database up to date in place. Existing
        clients and tokens keep working. Safe to run on every start."""
        def missing(table: str, column: str) -> bool:
            return column not in {r["name"] for r in self._conn.execute(
                f"PRAGMA table_info({table})")}
        for table, pair in (("refresh_tokens", "token_hash"),
                            ("access_tokens", "refresh_hash")):
            if missing(table, "family"):
                self._conn.execute(
                    f"ALTER TABLE {table} ADD COLUMN family TEXT")
            # Also covers rows an older release wrote after a rollback.
            self._conn.execute(f"UPDATE {table} SET family = {pair}"
                               " WHERE family IS NULL")
        if missing("oauth_clients", "last_used_at"):
            self._conn.execute(
                "ALTER TABLE oauth_clients ADD COLUMN last_used_at REAL")
            # Whether an existing client was ever used is unknown, so
            # treat them all as used.
            self._conn.execute("UPDATE oauth_clients SET last_used_at = ?",
                               (time.time(),))
        for row in self._conn.execute(
                "SELECT client_id, info_json FROM oauth_clients").fetchall():
            hashed = hash_client_secret(row["info_json"])
            if hashed != row["info_json"]:
                self._conn.execute(
                    "UPDATE oauth_clients SET info_json = ?"
                    " WHERE client_id = ?", (hashed, row["client_id"]))

    # -- users -------------------------------------------------------------
    def seed_user(self, username: str, password: str, *, subject: str,
                  kind: str) -> None:
        """Create or update a seeded account (owner / reviewer) from
        the environment. The password hash is replaced only when the
        configured password no longer verifies, so a restart does not
        re-hash needlessly. The subject never changes once set."""
        with self._lock, self._conn:
            row = self._conn.execute(
                "SELECT subject, password_hash FROM users"
                " WHERE username = ?", (username,)).fetchone()
            if row is None:
                self._conn.execute(
                    "INSERT INTO users (subject, username, password_hash,"
                    " kind, created_at) VALUES (?, ?, ?, ?, ?)",
                    (subject, username, hash_password(password), kind,
                     time.time()))
                return
            if row["subject"] != subject:
                raise AccountError(
                    f"Seeded username '{username}' already belongs to a "
                    "different account; refusing to take it over.")
            if not verify_password(password, row["password_hash"]):
                self._conn.execute(
                    "UPDATE users SET password_hash = ?, kind = ?"
                    " WHERE subject = ?",
                    (hash_password(password), kind, subject))
            else:
                self._conn.execute(
                    "UPDATE users SET kind = ? WHERE subject = ?",
                    (kind, subject))

    def create_user(self, username: str, password: str, *,
                    max_users: int | None = None) -> str:
        """Self-serve sign-up. Returns the new user's subject."""
        check_new_credentials(username, password)
        password_hash = hash_password(password)  # slow: outside the lock
        subject = "u_" + uuid.uuid4().hex
        with self._lock, self._conn:
            if max_users is not None:
                (count,) = self._conn.execute(
                    "SELECT COUNT(*) FROM users WHERE kind = 'user'"
                ).fetchone()
                if count >= max_users:
                    raise AccountError(
                        "Sign-up is temporarily closed: this server has "
                        "reached its account limit.")
            try:
                self._conn.execute(
                    "INSERT INTO users (subject, username, password_hash,"
                    " kind, created_at) VALUES (?, ?, ?, 'user', ?)",
                    (subject, username, password_hash, time.time()))
            except sqlite3.IntegrityError:
                raise AccountError("That username is taken.") from None
        return subject

    def authenticate(self, username: str, password: str) -> str | None:
        """The subject for valid credentials, else None. Unknown
        usernames cost the same scrypt work as wrong passwords."""
        with self._lock:
            row = self._conn.execute(
                "SELECT subject, password_hash FROM users"
                " WHERE username = ?", (username or "",)).fetchone()
        if row is None:
            verify_password(password or "", _DUMMY_HASH)
            return None
        if verify_password(password or "", row["password_hash"]):
            return row["subject"]
        return None

    def get_user(self, subject: str) -> dict | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT subject, username, kind, created_at FROM users"
                " WHERE subject = ?", (subject,)).fetchone()
        return dict(row) if row else None

    def delete_user(self, subject: str) -> None:
        """Remove the account row and every token issued to it."""
        with self._lock, self._conn:
            self._conn.execute("DELETE FROM users WHERE subject = ?",
                               (subject,))
            self._conn.execute(
                "DELETE FROM access_tokens WHERE subject = ?", (subject,))
            self._conn.execute(
                "DELETE FROM refresh_tokens WHERE subject = ?", (subject,))

    def count_users(self) -> int:
        with self._lock:
            (count,) = self._conn.execute(
                "SELECT COUNT(*) FROM users").fetchone()
        return count

    # -- OAuth clients -----------------------------------------------------
    def save_client(self, client_id: str, info_json: str) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT OR REPLACE INTO oauth_clients"
                " (client_id, info_json, created_at) VALUES (?, ?, ?)",
                (client_id, hash_client_secret(info_json), time.time()))

    def load_client(self, client_id: str) -> str | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT info_json FROM oauth_clients WHERE client_id = ?",
                (client_id,)).fetchone()
        return row["info_json"] if row else None

    def count_clients(self) -> int:
        with self._lock:
            (count,) = self._conn.execute(
                "SELECT COUNT(*) FROM oauth_clients").fetchone()
        return count

    # -- tokens ------------------------------------------------------------
    def save_grant(self, *, access: str, refresh: str, client_id: str,
                   subject: str | None, scopes: list[str],
                   resource: str | None, access_expires: int,
                   refresh_expires: int, family: str | None = None) -> None:
        a_hash, r_hash = token_hash(access), token_hash(refresh)
        scopes_json = json.dumps(scopes)
        family = family or r_hash
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT INTO access_tokens (token_hash, client_id, subject,"
                " scopes, resource, expires_at, refresh_hash, family)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (a_hash, client_id, subject, scopes_json, resource,
                 access_expires, r_hash, family))
            self._conn.execute(
                "INSERT INTO refresh_tokens (token_hash, client_id, subject,"
                " scopes, resource, expires_at, access_hash, family)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (r_hash, client_id, subject, scopes_json, resource,
                 refresh_expires, a_hash, family))
            self._conn.execute(
                "UPDATE oauth_clients SET last_used_at = ?"
                " WHERE client_id = ?", (time.time(), client_id))

    def _load_token(self, table: str, token: str) -> dict | None:
        with self._lock:
            row = self._conn.execute(
                f"SELECT * FROM {table} WHERE token_hash = ?",
                (token_hash(token),)).fetchone()
        if row is None:
            return None
        out = dict(row)
        out["scopes"] = json.loads(out["scopes"])
        return out

    def load_access(self, token: str) -> dict | None:
        return self._load_token("access_tokens", token)

    def load_refresh(self, token: str) -> dict | None:
        return self._load_token("refresh_tokens", token)

    def delete_access(self, token: str) -> None:
        with self._lock, self._conn:
            self._conn.execute("DELETE FROM access_tokens WHERE"
                               " token_hash = ?", (token_hash(token),))

    def delete_refresh(self, token: str) -> None:
        with self._lock, self._conn:
            self._conn.execute("DELETE FROM refresh_tokens WHERE"
                               " token_hash = ?", (token_hash(token),))

    def use_refresh(self, token: str) -> str | None:
        """Burn a refresh token (rotation) and remember it. Returns its
        family, or None when it was already gone. Its paired access
        token is left to expire on its own, as in v0.4."""
        h = token_hash(token)
        with self._lock, self._conn:
            row = self._conn.execute(
                "SELECT family, expires_at FROM refresh_tokens"
                " WHERE token_hash = ?", (h,)).fetchone()
            if row is None:
                return None
            self._conn.execute(
                "DELETE FROM refresh_tokens WHERE token_hash = ?", (h,))
            self._conn.execute(
                "INSERT OR REPLACE INTO used_refresh_tokens"
                " VALUES (?, ?, ?, ?)",
                (h, row["family"], time.time(), row["expires_at"]))
        return row["family"]

    def check_replay(self, token: str, now: float | None = None) -> bool:
        """A refresh token that is not live was presented. If it is a
        used one, past the retry window, end its whole family."""
        now = time.time() if now is None else now
        with self._lock, self._conn:
            row = self._conn.execute(
                "SELECT family, used_at FROM used_refresh_tokens"
                " WHERE token_hash = ?", (token_hash(token),)).fetchone()
            if row is None or now - row["used_at"] <= REFRESH_RETRY_SECONDS:
                return False
            self._delete_family(row["family"])
        return True

    def _delete_family(self, family: str) -> None:
        for table in ("access_tokens", "refresh_tokens"):
            self._conn.execute(
                f"DELETE FROM {table} WHERE family = ?", (family,))

    def revoke_grant(self, token: str) -> None:
        """Revoke every token from the same sign-in, given any one."""
        h = token_hash(token)
        with self._lock, self._conn:
            for table in ("access_tokens", "refresh_tokens"):
                row = self._conn.execute(
                    f"SELECT family FROM {table} WHERE token_hash = ?",
                    (h,)).fetchone()
                if row:
                    self._delete_family(row["family"])

    def purge_unused_clients(self, now: float | None = None) -> None:
        now = time.time() if now is None else now
        with self._lock, self._conn:
            self._conn.execute(
                "DELETE FROM oauth_clients WHERE last_used_at IS NULL"
                " AND created_at < ?", (now - UNUSED_CLIENT_TTL_SECONDS,))

    def purge_expired(self, now: float | None = None) -> None:
        now = int(now if now is not None else time.time())
        with self._lock, self._conn:
            self._conn.execute(
                "DELETE FROM access_tokens WHERE expires_at IS NOT NULL"
                " AND expires_at < ?", (now,))
            self._conn.execute(
                "DELETE FROM refresh_tokens WHERE expires_at IS NOT NULL"
                " AND expires_at < ?", (now,))
            self._conn.execute(
                "DELETE FROM used_refresh_tokens WHERE expires_at IS NOT NULL"
                " AND expires_at < ?", (now,))


class RateLimiter:
    """In-memory sliding-window limiter, keyed by any string (client
    IP, username). The server is single-instance by design (ADR-0003),
    so process memory is the right scope; a restart resets counts,
    which only ever errs toward letting a legitimate user back in."""

    def __init__(self, limit: int, window_seconds: float):
        self.limit = limit
        self.window = window_seconds
        self._hits: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    def _prune(self, key: str, now: float) -> list[float]:
        hits = [t for t in self._hits.get(key, []) if now - t < self.window]
        if hits:
            self._hits[key] = hits
        else:
            self._hits.pop(key, None)
        return hits

    def blocked(self, key: str, now: float | None = None) -> bool:
        now = time.time() if now is None else now
        with self._lock:
            return len(self._prune(key, now)) >= self.limit

    def hit(self, key: str, now: float | None = None) -> None:
        now = time.time() if now is None else now
        with self._lock:
            self._prune(key, now)
            self._hits.setdefault(key, []).append(now)
            if len(self._hits) > 50_000:  # bound memory under a flood
                oldest = sorted(self._hits, key=lambda k: self._hits[k][-1])
                for k in oldest[: len(oldest) // 2]:
                    self._hits.pop(k, None)
