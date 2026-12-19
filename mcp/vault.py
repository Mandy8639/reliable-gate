"""Gate Vault — real, persistent, per-user records for the MCP server.

v0.3 addition, server layer only (the ``reliable_gate/`` core is
untouched). Anthropic's directory review of v0.2 found that a resumed
hold ran against a fake executor only, making the public server a
demonstration instance rather than a connector that does real work
on a user's own data. The Vault is the smallest real-work surface
that fixes that:

- A user creates real records through the connector itself
  (``create_vault_record``); they are stored server-side in a SQLite
  database, namespaced by a caller-supplied ``vault_id`` string.
- v0.4: records are also OWNED by the signed-in user (the OAuth
  token subject, stamped at creation). Every query is scoped by
  owner AND vault_id, so a different signed-in user can never read,
  delete, or share the owner's records, even with the same
  vault_id: the same vault_id under two accounts is two vaults.
  (In v0.3 the vault_id alone was the isolation key; see ADR-0004,
  superseded by ADR-0005.)
- Records created before v0.4 have no owner (NULL). At startup the
  server claims them for the configured owner subject
  (``claim_unowned`` below): a single-tenant migration; until
  claimed they match no owner and are invisible to every caller.
- Irreversible actions on a record (delete, share) are NOT direct
  tools. They go through the gate's hold lifecycle (see server.py):
  evaluate -> HOLD -> approve -> resume, and resume executes them
  FOR REAL against this store, exactly once.

Persistence: one SQLite file (path from ``RELIABLE_GATE_VAULT_PATH``,
wired up in server.py). SQLite is stdlib, so the server layer gains
no new dependency. Reopening the same file (e.g. after a server
restart) sees the same records — that is the persistence contract,
and it is covered by tests.
"""
from __future__ import annotations

import os
import secrets
import sqlite3
import threading
import uuid
from datetime import datetime, timezone


class VaultError(ValueError):
    """Raised for invalid vault operations. Nothing is changed."""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _check_vault_id(vault_id: str) -> str:
    vault_id = (vault_id or "").strip()
    if not vault_id:
        raise VaultError("vault_id must be a non-empty string; it is "
                         "the namespace that groups your records "
                         "inside your account.")
    if len(vault_id) > 200:
        raise VaultError("vault_id is too long (max 200 characters).")
    return vault_id


def _check_owner(owner: str) -> str:
    owner = (owner or "").strip()
    if not owner:
        raise VaultError("owner must be a non-empty string (the "
                         "signed-in user's token subject); records "
                         "are never stored or read without an owner.")
    return owner


class VaultStore:
    """SQLite-backed store of vault records and share entries."""

    def __init__(self, path: str):
        self.path = path
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock, self._conn:
            self._conn.execute(
                "CREATE TABLE IF NOT EXISTS vault_records ("
                " id TEXT PRIMARY KEY,"
                " vault_id TEXT NOT NULL,"
                " title TEXT NOT NULL,"
                " content TEXT NOT NULL,"
                " created_at TEXT NOT NULL)")
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_vault_records_vault"
                " ON vault_records(vault_id)")
            self._conn.execute(
                "CREATE TABLE IF NOT EXISTS vault_shares ("
                " token TEXT PRIMARY KEY,"
                " vault_id TEXT NOT NULL,"
                " record_id TEXT NOT NULL,"
                " created_at TEXT NOT NULL)")
            # v0.4 migration: pre-existing databases gain an owner
            # column. Rows written before v0.4 keep owner NULL until
            # the startup claim assigns them (see claim_unowned).
            for table in ("vault_records", "vault_shares"):
                columns = {row[1] for row in self._conn.execute(
                    f"PRAGMA table_info({table})")}
                if "owner" not in columns:
                    self._conn.execute(
                        f"ALTER TABLE {table} ADD COLUMN owner TEXT")

    def claim_unowned(self, owner: str) -> int:
        """Startup migration (single-tenant): assign every record
        and share that has no owner yet to ``owner``. Returns how
        many records were claimed. Rows that already have an owner
        are never touched."""
        owner = _check_owner(owner)
        with self._lock, self._conn:
            cur = self._conn.execute(
                "UPDATE vault_records SET owner = ?"
                " WHERE owner IS NULL", (owner,))
            claimed = cur.rowcount
            self._conn.execute(
                "UPDATE vault_shares SET owner = ?"
                " WHERE owner IS NULL", (owner,))
        return claimed

    def count_records(self, *, owner: str) -> int:
        """All of this owner's records, across vaults (v0.5 quota)."""
        owner = _check_owner(owner)
        with self._lock:
            (count,) = self._conn.execute(
                "SELECT COUNT(*) FROM vault_records WHERE owner = ?",
                (owner,)).fetchone()
        return count

    def delete_owner_data(self, *, owner: str) -> dict:
        """Account deletion (v0.5): delete FOR REAL every record and
        share entry this owner has, in every vault."""
        owner = _check_owner(owner)
        with self._lock, self._conn:
            records = self._conn.execute(
                "DELETE FROM vault_records WHERE owner = ?",
                (owner,)).rowcount
            shares = self._conn.execute(
                "DELETE FROM vault_shares WHERE owner = ?",
                (owner,)).rowcount
        return {"records_deleted": records, "shares_deleted": shares}

    # -- records ---------------------------------------------------------
    def create_record(self, vault_id: str, title: str,
                      content: str, *, owner: str) -> dict:
        vault_id = _check_vault_id(vault_id)
        owner = _check_owner(owner)
        title = (title or "").strip()
        if not title:
            raise VaultError("title must be a non-empty string.")
        record = {
            "id": uuid.uuid4().hex,
            "vault_id": vault_id,
            "owner": owner,
            "title": title,
            "content": content or "",
            "created_at": _now(),
        }
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT INTO vault_records"
                " (id, vault_id, owner, title, content, created_at)"
                " VALUES (?, ?, ?, ?, ?, ?)",
                (record["id"], vault_id, owner, record["title"],
                 record["content"], record["created_at"]))
        return record

    def list_records(self, vault_id: str, *, owner: str) -> list[dict]:
        vault_id = _check_vault_id(vault_id)
        owner = _check_owner(owner)
        with self._lock:
            rows = self._conn.execute(
                "SELECT id, title, created_at FROM vault_records"
                " WHERE vault_id = ? AND owner = ?"
                " ORDER BY created_at, id",
                (vault_id, owner)).fetchall()
        return [dict(r) for r in rows]

    def get_record(self, vault_id: str, record_id: str, *,
                   owner: str) -> dict | None:
        vault_id = _check_vault_id(vault_id)
        owner = _check_owner(owner)
        with self._lock:
            row = self._conn.execute(
                "SELECT id, vault_id, owner, title, content, created_at"
                " FROM vault_records"
                " WHERE vault_id = ? AND owner = ? AND id = ?",
                (vault_id, owner, record_id)).fetchone()
        return dict(row) if row else None

    def delete_record(self, vault_id: str, record_id: str, *,
                      owner: str) -> dict:
        """Delete FOR REAL. Raises VaultError if the record is not in
        this owner's vault (missing, in another vault, or owned by
        another user: same error, so existence elsewhere is never
        revealed)."""
        vault_id = _check_vault_id(vault_id)
        owner = _check_owner(owner)
        with self._lock, self._conn:
            cur = self._conn.execute(
                "DELETE FROM vault_records"
                " WHERE vault_id = ? AND owner = ? AND id = ?",
                (vault_id, owner, record_id))
            if cur.rowcount == 0:
                raise VaultError(
                    f"No record '{record_id}' in this vault; "
                    "nothing deleted.")
            # Shares of a deleted record die with it.
            self._conn.execute(
                "DELETE FROM vault_shares"
                " WHERE vault_id = ? AND owner = ? AND record_id = ?",
                (vault_id, owner, record_id))
        return {"record_id": record_id, "deleted": True}

    # -- shares ----------------------------------------------------------
    def create_share(self, vault_id: str, record_id: str, *,
                     owner: str) -> dict:
        """Create a real share entry (token) for a record in this
        owner's vault. Raises VaultError if the record is not in
        this owner's vault."""
        vault_id = _check_vault_id(vault_id)
        owner = _check_owner(owner)
        if self.get_record(vault_id, record_id, owner=owner) is None:
            raise VaultError(
                f"No record '{record_id}' in this vault; "
                "nothing shared.")
        share = {
            "token": secrets.token_urlsafe(24),
            "vault_id": vault_id,
            "owner": owner,
            "record_id": record_id,
            "created_at": _now(),
        }
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT INTO vault_shares"
                " (token, vault_id, owner, record_id, created_at)"
                " VALUES (?, ?, ?, ?, ?)",
                (share["token"], vault_id, owner, record_id,
                 share["created_at"]))
        return share

    def list_shares(self, vault_id: str, record_id: str, *,
                    owner: str) -> list[dict]:
        vault_id = _check_vault_id(vault_id)
        owner = _check_owner(owner)
        with self._lock:
            rows = self._conn.execute(
                "SELECT token, record_id, created_at FROM vault_shares"
                " WHERE vault_id = ? AND owner = ? AND record_id = ?"
                " ORDER BY created_at",
                (vault_id, owner, record_id)).fetchall()
        return [dict(r) for r in rows]


class VaultExecutor:
    """Executor handed to ``HoldStore.resume()`` for vault holds.

    Duck-typed to the core executor interface: ``execute(call,
    decision)`` where decision is the synthetic ALLOW the HoldStore
    builds for an approved hold. It refuses anything else, exactly
    like ``FakeToolExecutor``, and then performs the held vault
    action FOR REAL against the VaultStore. The vault_id + record_id
    are re-checked against the store at execution time (the record
    must still be in that vault), so an approval can never act on
    another vault's record.

    v0.4: the executor is constructed per resume with the resuming
    user's subject as ``owner``, and the store re-check includes
    that owner; an approval can never act on another USER's record
    either, even if the vault_id matches.
    """

    def __init__(self, vault: VaultStore, owner: str | None = None):
        self.vault = vault
        self.owner = owner
        self.ledger: list[dict] = []

    def execute(self, call, decision) -> dict:
        if decision.decision != "ALLOW":
            raise AssertionError(
                f"Executor refused: {decision.decision} call must never "
                f"reach execution ({call.tool}). This is a bug, not a "
                "policy outcome.")
        if not self.owner:
            raise AssertionError(
                "VaultExecutor has no owner context; vault actions "
                "execute only on behalf of the hold's owner. This is "
                "a bug, not a policy outcome.")
        vault_id = str(call.args.get("vault_id", ""))
        record_id = str(call.args.get("record_id", ""))
        if call.tool == "delete_vault_record":
            outcome = self.vault.delete_record(
                vault_id, record_id, owner=self.owner)
            result = {"tool": call.tool, "args": call.args,
                      "env": call.env,
                      "status": "executed (real: vault record deleted)",
                      **outcome}
        elif call.tool == "share_vault_record":
            share = self.vault.create_share(
                vault_id, record_id, owner=self.owner)
            result = {"tool": call.tool, "args": call.args,
                      "env": call.env,
                      "status": "executed (real: vault share created)",
                      "share_token": share["token"],
                      "record_id": record_id,
                      "share_created_at": share["created_at"]}
        else:
            raise AssertionError(
                f"VaultExecutor cannot execute '{call.tool}'.")
        self.ledger.append(result)
        return result


class DispatchExecutor:
    """Routes a resumed hold to the right executor by tool name:
    vault tools execute for real on the Vault; every other (legacy)
    tool keeps the v0.2 behaviour — the library's FakeToolExecutor,
    i.e. a dry run for external calls this server cannot itself
    perform."""

    VAULT_TOOLS = {"delete_vault_record", "share_vault_record"}

    def __init__(self, vault: VaultStore, fake_executor,
                 owner: str | None = None):
        self._vault_executor = VaultExecutor(vault, owner=owner)
        self._fake_executor = fake_executor

    def execute(self, call, decision) -> dict:
        if call.tool in self.VAULT_TOOLS:
            return self._vault_executor.execute(call, decision)
        return self._fake_executor.execute(call, decision)
