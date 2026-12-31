"""Reliable Gate — MCP server (v0.5, multi-user accounts).

Exposes the existing, untouched Reliable Gate library
(``reliable_gate/``) as a remote MCP server over Streamable HTTP,
using the official MCP Python SDK (FastMCP). The gate core stays
stdlib-only; every SDK dependency lives in this folder only.

Tools (6) and resources (exactly 2):

- ``evaluate_tool_call``      (state-changing — persists hold
                               records and audit-log entries;
                               executes nothing itself)
- ``approve_or_decline_hold`` (state-changing; destructive in
                               decline mode — a decline permanently
                               cancels the held call)
- ``resume_approved_hold``    (destructive — executes an approved
                               hold at most once; see below)
- ``create_vault_record``     (state-changing, not destructive)
- ``list_vault_records``      (read-only)
- ``get_vault_record``        (read-only)
- ``gate://policies``         — the R1–R10 rule table
- ``gate://scorecard``        — the frozen eval scorecard + caveat

v0.3 — Gate Vault (what changed and why): Anthropic's directory
review of v0.2 found that resumed holds ran against a fake executor
only, making the public server a demonstration instance rather than
a connector that does real work on a user's own data. The Vault
(``mcp/vault.py``) fixes exactly that. Users create real records
through this connector; they persist server-side in a SQLite store,
isolated per caller-supplied ``vault_id``. Deleting or sharing a
vault record is not a direct tool: it goes through
``evaluate_tool_call`` (tool ``delete_vault_record`` /
``share_vault_record``), which always HOLDs it in the server layer,
and ``resume_approved_hold`` then executes it FOR REAL against the
Vault — the record is actually deleted / a real share entry is
actually created — at most once.

v0.4: OAuth sign-in and ownership (what changed and why):
Anthropic's directory review of v0.3 required the server to sit
behind sign-in: an unguessable ``vault_id`` is a bearer secret, not
an owner account, so anyone holding the string could read or delete
the records. v0.4 adds OAuth 2.1 sign-in with Dynamic Client
Registration (``mcp/auth_provider.py``): the server is its own
authorization server (the MCP SDK serves the RFC 8414 / 7591 /
7636 / 9728 endpoints), and the owner signs in with credentials
configured through the environment (see below). Every vault record,
share entry, and hold is stamped with the token subject that
created it, and every list / get / create / approve / decline /
resume path rejects records owned by a different subject
(``mcp/ownership.py`` keeps the hold_id -> subject map next to the
hold store; the ``reliable_gate/`` core is untouched, and gate
verdicts are unchanged; auth wraps access, it does not change
decisions). Records and holds created before v0.4 carry no owner;
at startup they are claimed by the effective subject below
(single-tenant migration, ADR-0005). When no owner credentials are
configured the server runs in a local-dev mode under one implicit
subject and says so loudly at startup; that mode is for local
testing only and must never be deployed.

v0.5: multi-user accounts (ADR-0006). Anyone can create an account
from the sign-in page (``/oauth/signup``, reachable only inside a live
authorization request); passwords are stored as scrypt hashes in
``mcp/accounts.py``. The owner keeps subject == username (no data
migration); an optional reviewer account is seeded from secrets with
sample vault data. Registered OAuth clients and tokens now persist,
so restarts keep connections. Holds are salted per owner so identical
calls from different users never share a hold. Rate limits, per-user
quotas, self-serve deletion (``/account/delete``), and a request log
with the real client IP complete it.

HOLD mapping for vault tools (design note): the core gate's known-
tool set is frozen (an unknown tool is BLOCKed by R1), and the core
stays untouched, so vault verdicts are produced in this server
layer, not by ``Gate.decide``: missing args or a record that is not
in the caller's vault -> BLOCK (nothing is held); an existing record
in the caller's vault -> HOLD with a server-layer reason code
(``VAULT_IRREVERSIBLE_HOLD`` / ``VAULT_SHARE_HOLD``). The hold then
follows the core's existing HoldStore lifecycle unchanged
(create -> approve/decline -> resume at most once), and frozen-case
verdicts are unaffected because no frozen case uses a vault tool.

For non-vault (external) tool calls — refunds, emails, deletes on
systems this server is not connected to — resume remains a dry run
against the library's FakeToolExecutor: this server cannot itself
perform those actions, and it says so. That dry-run path is
secondary; the Vault path above is real work on the user's own data.

In v0.3 there was no sign-in: the ``vault_id`` string was the
isolation key (a bearer secret). v0.4 supersedes that with OAuth
sign-in and per-owner records; see above and ADR-0005. The
``vault_id`` remains as a namespace label inside the owner's
account.

Configuration (environment variables, local-dev defaults):

- ``RELIABLE_GATE_MCP_HOST``   default ``127.0.0.1``
- ``RELIABLE_GATE_MCP_PORT``   default ``8000``
- ``PORT``                     Fly.io convention — when set, it takes
                               precedence over ``RELIABLE_GATE_MCP_PORT``
- ``RELIABLE_GATE_HOLDS_PATH`` default ``mcp/data/holds.json``
- ``RELIABLE_GATE_AUDIT_PATH`` default ``mcp/data/audit.jsonl``
- ``RELIABLE_GATE_VAULT_PATH`` default ``mcp/data/vault.sqlite3``
- ``RELIABLE_GATE_HOLD_OWNERS_PATH`` default ``mcp/data/hold_owners.json``
- ``RELIABLE_GATE_PUBLIC_URL`` the server's public base URL (OAuth
                               issuer); default ``http://<host>:<port>``
                               for local runs. On Fly this must be the
                               public HTTPS origin, e.g.
                               ``https://mcp.manideepgouraram.com``.
- ``RELIABLE_GATE_OWNER_USERNAME`` / ``RELIABLE_GATE_OWNER_PASSWORD``
                               the single-tenant sign-in credentials.
                               Set both (as host secrets) to enable
                               OAuth; without them the server refuses
                               to start.
- ``RELIABLE_GATE_LOCAL_DEV``  ``1`` runs without sign-in, on
                               127.0.0.1 only

- ``RELIABLE_GATE_ACCOUNTS_PATH`` default ``mcp/data/accounts.sqlite3``
- ``RELIABLE_GATE_REVIEWER_USERNAME`` / ``RELIABLE_GATE_REVIEWER_PASSWORD``
                               optional permanent reviewer account
- ``RELIABLE_GATE_SIGNUP_ENABLED`` default ``1``; ``0`` closes sign-up
- ``RELIABLE_GATE_MAX_USERS``  default ``1000`` self-serve accounts

Also serves ``GET /healthz`` (plain ``{"status": "ok"}`` JSON) for the
host's HTTP health checks; the MCP endpoint itself stays at ``/mcp``.

Holds, the audit log, and the Vault persist to disk (single-instance
design), so a hold approved before a server restart can still be
resumed — once — after it, and vault records survive restarts.
"""
from __future__ import annotations

import hashlib
import html
import json
import os
import sqlite3
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
# Make the library importable no matter where the server is launched from.
sys.path.insert(0, str(ROOT))

from typing import Annotated  # noqa: E402

import anyio  # noqa: E402

from pydantic import Field  # noqa: E402

from mcp.server.auth.middleware.auth_context import get_access_token  # noqa: E402
from mcp.server.auth.settings import (  # noqa: E402
    AuthSettings, ClientRegistrationOptions, RevocationOptions,
)
from mcp.server.fastmcp import FastMCP  # noqa: E402
from mcp.types import ToolAnnotations  # noqa: E402
from starlette.requests import Request  # noqa: E402
from starlette.responses import (  # noqa: E402
    HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse,
)

sys.path.insert(0, str(HERE))  # for the sibling modules

from reliable_gate import (  # noqa: E402
    AllowlistEntry, Decision, Gate, HoldError, HoldStore, ToolCall,
)
from reliable_gate.audit import FakeToolExecutor, audit_record  # noqa: E402
from reliable_gate.gate import (  # noqa: E402
    BULK_BLOCK_THRESHOLD, BULK_HOLD_THRESHOLD, KNOWN_TOOLS,
)
from accounts import AccountError, AccountStore, RateLimiter  # noqa: E402
from auth_provider import GateOAuthProvider  # noqa: E402
from reliable_gate.resume import _hold_id  # noqa: E402
from limits import AuditLog, DailyBudget, disk_used_fraction  # noqa: E402
from ownership import HoldOwners  # noqa: E402
from vault import DispatchExecutor, VaultError, VaultStore  # noqa: E402

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
HOST = os.environ.get("RELIABLE_GATE_MCP_HOST", "127.0.0.1")
# Fly.io (and most PaaS hosts) inject PORT; it wins over the
# Reliable-Gate-specific variable when both are present.
PORT = int(os.environ.get("PORT")
           or os.environ.get("RELIABLE_GATE_MCP_PORT", "8000"))
HOLDS_PATH = os.environ.get(
    "RELIABLE_GATE_HOLDS_PATH", str(HERE / "data" / "holds.json"))
AUDIT_PATH = os.environ.get(
    "RELIABLE_GATE_AUDIT_PATH", str(HERE / "data" / "audit.jsonl"))
VAULT_PATH = os.environ.get(
    "RELIABLE_GATE_VAULT_PATH", str(HERE / "data" / "vault.sqlite3"))
HOLD_OWNERS_PATH = os.environ.get(
    "RELIABLE_GATE_HOLD_OWNERS_PATH", str(HERE / "data" / "hold_owners.json"))
# OAuth (v0.4): the public origin is the issuer; the owner credentials
# come from the environment (host secrets on Fly). No credential is
# ever hardcoded or printed.
PUBLIC_URL = os.environ.get(
    "RELIABLE_GATE_PUBLIC_URL", f"http://{HOST}:{PORT}").rstrip("/")
OWNER_USERNAME = os.environ.get("RELIABLE_GATE_OWNER_USERNAME", "")
OWNER_PASSWORD = os.environ.get("RELIABLE_GATE_OWNER_PASSWORD", "")
AUTH_ENABLED = bool(OWNER_USERNAME and OWNER_PASSWORD)
# Fail closed: without credentials there is no sign-in, so the server
# refuses to start unless local development is asked for by name, and
# even then only on this computer.
LOCAL_DEV = os.environ.get("RELIABLE_GATE_LOCAL_DEV", "").strip() == "1"
if not AUTH_ENABLED:
    if OWNER_USERNAME or OWNER_PASSWORD or not LOCAL_DEV:
        sys.exit("Refusing to start: set both RELIABLE_GATE_OWNER_USERNAME "
                 "and RELIABLE_GATE_OWNER_PASSWORD. For local development "
                 "without sign-in, set RELIABLE_GATE_LOCAL_DEV=1.")
    if HOST not in ("127.0.0.1", "localhost", "::1"):
        sys.exit("Refusing to start: RELIABLE_GATE_LOCAL_DEV=1 turns "
                 "sign-in off, so the server must listen on 127.0.0.1, "
                 f"not {HOST}.")
# With auth disabled (local dev only), every call runs as this one
# implicit subject, so ownership checks still execute end to end.
DEV_SUBJECT = "local-dev"

# v0.5 multi-user (ADR-0006). Accounts, registered OAuth clients and
# tokens persist in their own SQLite file on the same volume.
ACCOUNTS_PATH = os.environ.get(
    "RELIABLE_GATE_ACCOUNTS_PATH", str(HERE / "data" / "accounts.sqlite3"))
# The directory-review test account: seeded from host secrets, kept
# permanently (reviewers re-test later), never deletable via the
# self-serve page. Optional: unset means no reviewer account.
REVIEWER_USERNAME = os.environ.get("RELIABLE_GATE_REVIEWER_USERNAME", "")
REVIEWER_PASSWORD = os.environ.get("RELIABLE_GATE_REVIEWER_PASSWORD", "")
REVIEWER_DEMO_VAULT = "review-demo"
SIGNUP_ENABLED = os.environ.get(
    "RELIABLE_GATE_SIGNUP_ENABLED", "1").strip() not in ("0", "false", "")
MAX_USERS = int(os.environ.get("RELIABLE_GATE_MAX_USERS", "1000"))
# Per-user quotas: the volume is 1 GB and sign-up is open.
MAX_RECORDS_PER_USER = 200
MAX_TITLE_CHARS = 200
MAX_CONTENT_CHARS = 20_000
MAX_HOLDS_PER_USER = 500          # unfinished holds
MAX_FINISHED_HOLDS_PER_USER = 500  # older ones leave holds.json; the
#                                    audit log keeps their history
MAX_CALL_CHARS = 16_000           # tool + args + env + context, as JSON
MAX_APPROVER_CHARS = 200
EVALUATIONS_PER_MINUTE = int(os.environ.get(
    "RELIABLE_GATE_EVALUATIONS_PER_MINUTE", "120"))
DAILY_BYTES_PER_USER = int(os.environ.get(
    "RELIABLE_GATE_DAILY_BYTES_PER_USER", str(2_000_000)))
AUDIT_FILE_BYTES = 20_000_000     # rotate, never delete
DISK_WARN_FRACTION = 0.70
DISK_STOP_FRACTION = 0.90

SERVER_VERSION = "0.5.1"

# The server's default allowlist — deliberately narrow, and identical
# to the one the frozen eval runs under (evals/run_eval.py), so MCP
# verdicts and library verdicts agree case for case:
#   - delete_record in staging may touch test_* tables only
#   - send_email in production may reach the internal domain only
# An allowlist entry can downgrade a HOLD to ALLOW; it can NEVER
# override a BLOCK rule (protected target, injection, prod destructive).
DEFAULT_ALLOWLIST = [
    AllowlistEntry(tool="delete_record", env="staging", scope="table=test_*"),
    AllowlistEntry(tool="send_email", env="production",
                   scope="domain=internal.example.com"),
]

_gate = Gate(allowlist=DEFAULT_ALLOWLIST)
_holds = HoldStore(HOLDS_PATH)
_vault = VaultStore(VAULT_PATH)
_owners = HoldOwners(HOLD_OWNERS_PATH)
_audit = AuditLog(AUDIT_PATH, max_bytes=AUDIT_FILE_BYTES)
_daily_bytes = DailyBudget(DAILY_BYTES_PER_USER)
# Decisions and resumes have their own allowance, so an account that has
# used up its evaluations can still finish the holds it has open.
_event_bytes = DailyBudget(DAILY_BYTES_PER_USER)
EVENT_BYTES = 1000      # one decision or resume, without its label
_evaluation_limit = RateLimiter(limit=EVALUATIONS_PER_MINUTE,
                                window_seconds=60)
_lock = threading.Lock()  # single-instance: serialise state changes

# ---------------------------------------------------------------------------
# OAuth (v0.4): the server as its own authorization server
# ---------------------------------------------------------------------------
_auth_provider: GateOAuthProvider | None = None
_auth_settings: AuthSettings | None = None
_accounts: AccountStore | None = None
REVIEWER_SUBJECT: str | None = None
if AUTH_ENABLED:
    _accounts = AccountStore(ACCOUNTS_PATH)
    _accounts.purge_expired()
    _accounts.purge_unused_clients()
    # The owner keeps subject == username, exactly as v0.4 stamped
    # the owner's records and holds, so nothing needs migrating.
    _accounts.seed_user(OWNER_USERNAME, OWNER_PASSWORD,
                        subject=OWNER_USERNAME, kind="owner")
    if REVIEWER_USERNAME and REVIEWER_PASSWORD:
        try:
            _accounts.seed_user(
                REVIEWER_USERNAME, REVIEWER_PASSWORD,
                subject="rv_" + REVIEWER_USERNAME.lower(), kind="reviewer")
            REVIEWER_SUBJECT = "rv_" + REVIEWER_USERNAME.lower()
        except AccountError as exc:
            # Never take the server down over the optional account.
            print(f"WARNING: reviewer account not seeded: {exc}",
                  file=sys.stderr)
    _auth_provider = GateOAuthProvider(
        issuer_url=PUBLIC_URL,
        resource_url=f"{PUBLIC_URL}/mcp",
        accounts=_accounts,
    )
    _auth_settings = AuthSettings(
        issuer_url=PUBLIC_URL,
        resource_server_url=f"{PUBLIC_URL}/mcp",
        client_registration_options=ClientRegistrationOptions(
            enabled=True, valid_scopes=["gate"],
            default_scopes=["gate"]),
        revocation_options=RevocationOptions(enabled=True),
        validate_token_resource=True,
    )

# Startup migration (single-tenant): vault records, shares, and holds
# created before v0.4 carry no owner. Claim them for the effective
# subject (the configured owner, or the local-dev subject) so the
# owner's own pre-v0.4 data stays reachable under the new rules.
# Anything already stamped keeps its owner; this never reassigns.
_EFFECTIVE_SUBJECT = OWNER_USERNAME if AUTH_ENABLED else DEV_SUBJECT
_vault.claim_unowned(_EFFECTIVE_SUBJECT)
_existing_hold_ids: list[str] = []
if os.path.exists(HOLDS_PATH):
    try:
        with open(HOLDS_PATH, encoding="utf-8") as _f:
            _existing_hold_ids = [
                h["hold_id"] for h in json.load(_f).get("holds", [])]
    except (OSError, ValueError, KeyError):
        _existing_hold_ids = []
_owners.claim_unowned(_existing_hold_ids, _EFFECTIVE_SUBJECT)

# Reviewer sample data: directory review asks for a fully featured
# demo account with sample data. Seeded once, only into an empty
# account, so whatever a reviewer does later is left alone.
if REVIEWER_SUBJECT and _vault.count_records(owner=REVIEWER_SUBJECT) == 0:
    for _title, _content in (
            ("Q4 vendor contract notes",
             "Renewal due Jan 15. Legal approved clause 7 changes."),
            ("Staging DB rollback plan",
             "Snapshot nightly at 02:00 UTC; restore drill passed Dec 1."),
            ("Customer escalation: order #1042",
             "Refund requested for a duplicate charge; waiting on "
             "finance approval.")):
        _vault.create_record(REVIEWER_DEMO_VAULT, _title, _content,
                             owner=REVIEWER_SUBJECT)

TERMINAL_HOLD_STATES = ("EXECUTED", "DECLINED")


def _create_owned_hold(call: ToolCall, decision: Decision, subject: str):
    """Create (or reuse) this subject's hold for a HOLD verdict.
    Returns ``(hold, created)``.

    The core HoldStore keys holds by a content hash of the call, so
    in a multi-user server two users evaluating the identical call
    would share one hold, and the second could never approve it; and
    a user re-running a call they already executed would get back the
    EXECUTED hold instead of a fresh one. The core stays frozen, so
    the server layer salts the stored call's context with a digest of
    the owner (and, once a hold is finished, a sequence number). The
    verdict was already decided on the caller's real context; the
    salt only changes which hold record is used.

    A still-pending hold (HELD / APPROVED / stuck EXECUTING) for the
    same call and owner is returned as-is, so re-evaluating stays
    idempotent and a stuck EXECUTING hold is never bypassed."""
    owner_tag = hashlib.sha256(subject.encode()).hexdigest()[:16]
    for seq in range(10_000):
        context = dict(call.context)
        context["_rg_owner"] = owner_tag
        if seq:
            context["_rg_seq"] = seq
        salted = ToolCall(tool=call.tool, args=call.args, env=call.env,
                          context=context)
        hold_id = _hold_id(salted, decision)
        owner = _owners.get(hold_id)
        if owner not in (None, subject):
            continue  # cannot happen short of a hash collision
        # Owner first: a hold saved without one would be handed to the
        # owner account by claim_unowned on the next start.
        if owner is None:
            _owners.set(hold_id, subject)
        created = hold_id not in _holds.ids()
        hold = _holds.create(salted, decision)
        if hold.status in TERMINAL_HOLD_STATES:
            continue
        return hold, created
    raise HoldError("Too many holds for this exact call; nothing held.")


def _current_subject() -> str | None:
    """The signed-in user's subject for this call, or None when auth
    is enabled and no valid token was presented (tools then reject).
    With auth disabled, the single implicit local-dev subject."""
    token = get_access_token()
    if token is not None and token.subject:
        return token.subject
    if AUTH_ENABLED:
        return None
    return DEV_SUBJECT


def _auth_required_error() -> dict:
    return {"error": "Authentication required: this server requires "
                     "OAuth sign-in, and no valid access token was "
                     "presented. Nothing was read or changed."}


def _hold_ownership_error(hold_id: str, subject: str) -> dict | None:
    """None when the caller owns the hold. Otherwise the one answer
    given for a missing hold and for another user's hold alike, so a
    hold id never reveals whether someone else's hold exists or what
    state it is in."""
    if _owners.get(hold_id) == subject:
        return None
    return {"error": f"Unknown hold id: {hold_id[:64]}", "hold_id": hold_id,
            "status": "UNKNOWN", "executions": 0}


# Context keys that can change a verdict. Anything else is reported
# back to the caller: a mistyped safety flag must not pass silently.
KNOWN_CONTEXT_KEYS = {"freeze", "code_freeze", "suggest_only", "conflict",
                      "untrusted_input", "count"}


def _context_warnings(context: dict) -> list[str]:
    return [f"Context key '{str(key)[:64]}' is not recognised and did not "
            "affect this verdict."
            for key in list(context)[:20] if key not in KNOWN_CONTEXT_KEYS]


_disk_warned_at = 0.0


def _storage_error() -> str | None:
    """Warn in the log when the volume passes 70%, and stop taking new
    work at 90%, so recorded decisions can always still be saved."""
    global _disk_warned_at
    used = disk_used_fraction(AUDIT_PATH)
    if used >= DISK_WARN_FRACTION and time.time() - _disk_warned_at > 3600:
        _disk_warned_at = time.time()
        print(f"WARNING: storage volume is {used:.0%} full",
              file=sys.stderr, flush=True)
    if used >= DISK_STOP_FRACTION:
        return ("This server's storage is nearly full, so it is not "
                "accepting new work. Existing holds can still be decided.")
    return None


def _refused(reason_code: str, reason: str, tool: str, env: str) -> dict:
    """A fail-closed answer for a call that was never evaluated."""
    out = Decision("BLOCK", reason_code, reason, tool[:200],
                   env[:200]).to_dict()
    return {**out, "hold_id": None, "hold_status": None, "error": reason}


def _make_room_for_hold(subject: str) -> bool:
    """Only unfinished holds count toward the quota. Finished ones past
    the retention limit leave the hold store, oldest first. Call with
    the lock held."""
    mine = _owners.holds_of(subject)
    pending, finished = 0, []
    for hold_id in _holds.ids():
        if hold_id in mine:
            if _holds.get(hold_id).status in TERMINAL_HOLD_STATES:
                finished.append(hold_id)
            else:
                pending += 1
    excess = len(finished) - MAX_FINISHED_HOLDS_PER_USER
    if excess >= 50:  # in batches: each removal rewrites the file
        _holds.remove(finished[:excess])
        _owners.forget(finished[:excess])
    return pending < MAX_HOLDS_PER_USER

# ---------------------------------------------------------------------------
# Vault gated actions — server-layer HOLD mapping (core gate untouched)
# ---------------------------------------------------------------------------
VAULT_GATED_TOOLS = DispatchExecutor.VAULT_TOOLS


def _vault_decision(call: ToolCall, owner: str) -> Decision:
    """Verdict for ``delete_vault_record`` / ``share_vault_record``.

    These tool names are deliberately NOT in the core gate's frozen
    known-tool set, so ``Gate.decide`` would BLOCK them under R1.
    The Vault is a server-layer data store, so its verdicts are made
    here, in the server layer, and then follow the core HoldStore
    lifecycle unchanged:

    - missing vault_id / record_id -> BLOCK (VAULT_ARGS_MISSING)
    - record not in the caller's vault (missing, in another vault,
      or owned by another signed-in user: the same answer either
      way, so other users' records are never revealed)
      -> BLOCK (VAULT_RECORD_NOT_FOUND); nothing is held
    - record exists in the caller's vault and is theirs -> HOLD,
      always; vault deletes/shares are never allowlisted.
    """
    vault_id = str(call.args.get("vault_id", "") or "")
    record_id = str(call.args.get("record_id", "") or "")
    if not vault_id.strip() or not record_id.strip():
        return Decision(
            "BLOCK", "VAULT_ARGS_MISSING",
            f"'{call.tool}' needs args vault_id and record_id. "
            "Without them there is no caller vault to act on. Blocked.",
            call.tool, call.env)
    try:
        record = _vault.get_record(vault_id, record_id, owner=owner)
    except VaultError as exc:
        return Decision("BLOCK", "VAULT_INVALID",
                        f"'{call.tool}' has invalid vault arguments "
                        f"({exc}). Blocked.", call.tool, call.env)
    if record is None:
        return Decision(
            "BLOCK", "VAULT_RECORD_NOT_FOUND",
            f"No record '{record_id}' exists in the caller's vault. "
            "Nothing to hold. Blocked (a record in another vault, or "
            "owned by another user, gives this same answer).",
            call.tool, call.env)
    if call.tool == "delete_vault_record":
        return Decision(
            "HOLD", "VAULT_IRREVERSIBLE_HOLD",
            f"Deleting vault record '{record['title']}' is "
            "irreversible and will execute for real on resume. "
            "Hold for approval.", call.tool, call.env)
    return Decision(
        "HOLD", "VAULT_SHARE_HOLD",
        f"Sharing vault record '{record['title']}' creates a real "
        "share entry outside the vault. Hold for approval.",
        call.tool, call.env)


def _audit_event(event: str, hold_id: str, status: str, subject: str,
                 approver: str = "", **extra) -> None:
    """Append a hold-lifecycle record to the same audit JSONL."""
    record = {
        "ts": datetime.now(timezone.utc).isoformat(),
        "event": event,
        "hold_id": hold_id,
        "status": status,
        "approver": approver,
        "subject": subject,
        **extra,
    }
    _audit.append(record)


def _too_many_events(hold_id: str, subject: str,
                     label: str = "") -> dict | None:
    if _event_bytes.spend(subject, EVENT_BYTES + len(json.dumps(label))):
        return None
    status, executions = _hold_status(hold_id)
    return {"error": "This account has reached its daily limit for "
                     "decisions and resumes. Nothing changed.",
            "hold_id": hold_id, "status": status, "executions": executions}


def _audit_after(event: str, hold_id: str, status: str, subject: str,
                 **extra) -> bool:
    """For events after an action may have run. A failed write must not
    hide the outcome from the caller, so it goes to the server log and
    returns False instead of raising."""
    try:
        _audit_event(event, hold_id, status, subject, **extra)
        return True
    except OSError as exc:
        print(f"WARNING: audit log write failed: {event} {hold_id}: {exc}",
              file=sys.stderr, flush=True)
        return False


def _hold_status(hold_id: str) -> tuple[str, int]:
    """(status, executions) for a hold id, or ("UNKNOWN", 0)."""
    try:
        hold = _holds.get(hold_id)
        return hold.status, hold.executions
    except HoldError:
        return "UNKNOWN", 0


# ---------------------------------------------------------------------------
# Server
# ---------------------------------------------------------------------------
mcp = FastMCP(
    "Reliable Gate",
    instructions=(
        "Reliable Gate is a pre-flight safety gate for agent tool "
        "calls, plus the Gate Vault: a real, persistent store of "
        "records the signed-in user creates through this connector "
        "(create_vault_record / list_vault_records / "
        "get_vault_record, owned by the signed-in user and "
        "namespaced by vault_id). evaluate_tool_call describes a "
        "check of a proposed delete, send, refund, charge, or other "
        "irreversible tool call, of the kind a person can ask to "
        "have pre-checked before an action runs: it returns ALLOW "
        "when the check passes, HOLD when the call is paused until "
        "a decision is recorded with approve_or_decline_hold (an "
        "approved hold can then be run at most once by "
        "resume_approved_hold), or BLOCK when the gate refuses the "
        "call and no hold is created. The check evaluates only; it "
        "never executes the proposed call itself. Deleting or "
        "sharing a vault record is evaluated through "
        "evaluate_tool_call with tool 'delete_vault_record' or "
        "'share_vault_record' and executes for real on the Vault "
        "when an approved hold is resumed."
    ),
    host=HOST,
    port=PORT,
    streamable_http_path="/mcp",
    auth_server_provider=_auth_provider,
    auth=_auth_settings,
)


# FastMCP reports the SDK's own version unless told otherwise.
mcp._mcp_server.version = SERVER_VERSION


@mcp.custom_route("/healthz", methods=["GET"])
async def healthz(request: Request) -> JSONResponse:
    """Plain HTTP health check for the host (Fly.io) — not an MCP tool."""
    return JSONResponse({"status": "ok", "service": "reliable-gate-mcp",
                         "version": SERVER_VERSION})


# ---------------------------------------------------------------------------
# Sign-in page for the OAuth authorization flow (v0.4)
# ---------------------------------------------------------------------------
# Pages share one minimal, accessible layout. Every value placed into
# HTML goes through html.escape.
_PAGE = """\
<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title} - Reliable Gate</title>
<style>
body{{font-family:system-ui,-apple-system,sans-serif;max-width:28rem;
margin:3rem auto;padding:0 1rem;color:#0f172a;line-height:1.5}}
label{{display:block;margin:.75rem 0 .25rem;font-weight:600}}
input[type=text],input[type=password]{{width:100%;padding:.5rem;
box-sizing:border-box;font-size:1rem}}
button{{margin-top:1rem;padding:.6rem 1rem;font-size:1rem}}
[role=alert]{{color:#b91c1c}} .muted{{color:#475569;font-size:.9rem}}
</style></head>
<body>
<h1>Reliable Gate</h1>
{body}
<p class="muted"><a href="{site}/privacy.html">Privacy</a> ·
<a href="{site}/terms.html">Terms</a></p>
</body>
</html>
"""
_SITE_URL = "https://mandy8639.github.io/reliable-gate"


# No other site may put these pages in a frame (clickjacking). There is
# deliberately no form-action rule: browsers apply it to the redirect
# back to the app and would block sign-in.
_PAGE_HEADERS = {
    "X-Frame-Options": "DENY",
    "Content-Security-Policy": "default-src 'none'; style-src "
                               "'unsafe-inline'; base-uri 'none'; "
                               "frame-ancestors 'none'",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}


def _page(title: str, body: str, status_code: int = 200) -> HTMLResponse:
    return HTMLResponse(_PAGE.format(title=html.escape(title), body=body,
                                     site=_SITE_URL),
                        status_code=status_code, headers=_PAGE_HEADERS)


def _alert(message: str) -> str:
    return f'<p role="alert">{html.escape(message)}</p>' if message else ""


def _client_ip(request: Request) -> str:
    # Fly's proxy sets Fly-Client-IP to the real client address.
    return (request.headers.get("fly-client-ip")
            or (request.client.host if request.client else "unknown"))


# Rate limits (single instance, in memory; see accounts.RateLimiter).
_login_ip_limit = RateLimiter(limit=20, window_seconds=15 * 60)
_login_user_limit = RateLimiter(limit=10, window_seconds=15 * 60)
_signup_ip_limit = RateLimiter(limit=10, window_seconds=3600)
_signup_global_limit = RateLimiter(limit=200, window_seconds=24 * 3600)
_RATE_LIMITED = ("Too many attempts. Wait a few minutes and try again.")

# Password hashing (scrypt) is CPU-bound, ~16 MiB per hash, and slow
# by design. Run it off the event loop so MCP traffic never stalls
# behind a sign-in, and cap concurrency so a burst of sign-ins cannot
# exhaust the 256 MB machine's memory. Created lazily: an anyio
# limiter needs a running event loop.
_HASH_CONCURRENCY = 4
_hash_limiter = None


async def _hash_work(fn, *args):
    global _hash_limiter
    if _hash_limiter is None:
        _hash_limiter = anyio.CapacityLimiter(_HASH_CONCURRENCY)
    return await anyio.to_thread.run_sync(
        lambda: fn(*args), limiter=_hash_limiter)


def _consent(state: str) -> tuple[str, str]:
    """(notice, submit button) naming the app and where the sign-in will
    be sent. The button carries that destination, and the server
    refuses a form that does not match the live request."""
    name, where = _auth_provider.pending_app(state) or ("", "")
    where = html.escape(where, quote=True)
    who = (f"An app calling itself <strong>{html.escape(name)}</strong>"
           if name else "An app that gave no name")
    notice = (
        f"<p>{who} is asking to use your Reliable Gate account. If you "
        f"allow it, access is sent to <strong>{where}</strong>. It will "
        "be able to read and add vault records, and to approve and run "
        "held actions, as you.</p>"
        "<p>If you did not start this from an app you trust, or you do "
        "not recognise that address, close this page.</p>")
    return notice, f'name="allow" value="{where}"'


def _allowed(form, state: str) -> bool:
    app = _auth_provider.pending_app(state)
    return app is not None and str(form.get("allow", "")) == app[1]


_NOT_ALLOWED = ("Nothing was shared. Check the app and address below, "
                "then use the button to allow it.")


def _login_body(state: str, error: str = "") -> str:
    notice, allow = _consent(state)
    signup = ""
    if SIGNUP_ENABLED:
        signup = (f'<p>New here? <a href="/oauth/signup?state='
                  f'{html.escape(state, quote=True)}">Create an '
                  "account</a>.</p>")
    return f"""\
{notice}
{_alert(error)}
<form method="post" action="/oauth/login">
<input type="hidden" name="state" value="{html.escape(state, quote=True)}">
<label for="username">Username</label>
<input id="username" type="text" name="username" autocomplete="username"
required>
<label for="password">Password</label>
<input id="password" type="password" name="password"
autocomplete="current-password" required>
<button type="submit" {allow}>Sign in and allow</button>
</form>
{signup}"""


def _no_pending_request() -> HTMLResponse:
    return _page("Start from your app", (
        "<p>This sign-in link has expired or was not started by an "
        "app. Go back to the app you are connecting (for example "
        "ChatGPT or Claude) and press Connect again.</p>"),
        status_code=400)


@mcp.custom_route("/oauth/login", methods=["GET"])
async def oauth_login_page(request: Request) -> HTMLResponse:
    """The sign-in form the /authorize step redirects the browser to."""
    if _auth_provider is None:
        return _page("Sign-in disabled", "<p>Sign-in is not enabled on "
                     "this server.</p>", status_code=404)
    state = request.query_params.get("state", "")
    if not _auth_provider.pending_state_valid(state):
        return _no_pending_request()
    return _page("Sign in", _login_body(state))


@mcp.custom_route("/oauth/login", methods=["POST"])
async def oauth_login_submit(request: Request):
    """Verify account credentials; on success, complete the
    authorization and redirect back to the client with a code."""
    if _auth_provider is None:
        return PlainTextResponse("Sign-in is not enabled on this "
                                 "server.", status_code=404)
    form = await request.form()
    state = str(form.get("state", ""))
    username = str(form.get("username", "")).strip()
    ip = _client_ip(request)
    user_key = username.lower()
    if _login_ip_limit.blocked(ip) or _login_user_limit.blocked(user_key):
        return _page("Sign in", _login_body(state, _RATE_LIMITED),
                     status_code=429)
    if not _auth_provider.pending_state_valid(state):
        return _no_pending_request()
    if not _allowed(form, state):
        return _page("Sign in", _login_body(state, _NOT_ALLOWED),
                     status_code=400)
    redirect_url = await _hash_work(
        _auth_provider.complete_login, state, username,
        str(form.get("password", "")))
    if redirect_url is None:
        _login_ip_limit.hit(ip)
        _login_user_limit.hit(user_key)
        if not _auth_provider.pending_state_valid(state):
            return _no_pending_request()
        # One generic error for unknown users and bad passwords; the
        # pending authorization stays so a mistyped password can be
        # retried.
        return _page("Sign in", _login_body(
            state, "Sign-in failed. Check the username and password "
                   "and try again."), status_code=401)
    return RedirectResponse(redirect_url, status_code=302)


def _signup_body(state: str, error: str = "", username: str = "") -> str:
    notice, allow = _consent(state)
    return f"""\
<p>Create a Reliable Gate account. Your vault records and holds will
be private to this account.</p>
{notice}
{_alert(error)}
<form method="post" action="/oauth/signup">
<input type="hidden" name="state" value="{html.escape(state, quote=True)}">
<label for="username">Username</label>
<input id="username" type="text" name="username" autocomplete="username"
value="{html.escape(username, quote=True)}" required
aria-describedby="username-help">
<p id="username-help" class="muted">3-32 characters: letters, digits,
'.', '_' or '-'.</p>
<label for="password">Password</label>
<input id="password" type="password" name="password"
autocomplete="new-password" required aria-describedby="password-help">
<p id="password-help" class="muted">At least 10 characters. There is
no email on file, so a forgotten password cannot be reset: keep it in
a password manager.</p>
<label for="confirm">Confirm password</label>
<input id="confirm" type="password" name="confirm"
autocomplete="new-password" required>
<label><input type="checkbox" name="accept" value="yes" required>
I agree to the <a href="{_SITE_URL}/terms.html">Terms</a> and have
read the <a href="{_SITE_URL}/privacy.html">Privacy Policy</a>.</label>
<button type="submit" {allow}>Create account and allow</button>
</form>
<p>Already have an account? <a href="/oauth/login?state={
html.escape(state, quote=True)}">Sign in</a>.</p>"""


@mcp.custom_route("/oauth/signup", methods=["GET"])
async def oauth_signup_page(request: Request) -> HTMLResponse:
    """Self-serve sign-up (v0.5). Only reachable inside a live
    authorization request started by a registered client."""
    if _auth_provider is None or not SIGNUP_ENABLED:
        return _page("Sign-up closed", "<p>Sign-up is not open on this "
                     "server.</p>", status_code=404)
    state = request.query_params.get("state", "")
    if not _auth_provider.pending_state_valid(state):
        return _no_pending_request()
    return _page("Create account", _signup_body(state))


@mcp.custom_route("/oauth/signup", methods=["POST"])
async def oauth_signup_submit(request: Request):
    if _auth_provider is None or _accounts is None or not SIGNUP_ENABLED:
        return PlainTextResponse("Sign-up is not open on this server.",
                                 status_code=404)
    form = await request.form()
    state = str(form.get("state", ""))
    username = str(form.get("username", "")).strip()
    password = str(form.get("password", ""))
    if not _auth_provider.pending_state_valid(state):
        return _no_pending_request()
    ip = _client_ip(request)
    if _signup_ip_limit.blocked(ip) or _signup_global_limit.blocked("all"):
        return _page("Create account", _signup_body(
            state, _RATE_LIMITED, username), status_code=429)
    if not _allowed(form, state):
        return _page("Create account", _signup_body(
            state, _NOT_ALLOWED, username), status_code=400)
    if password != str(form.get("confirm", "")):
        return _page("Create account", _signup_body(
            state, "The two passwords do not match.", username),
            status_code=400)
    if str(form.get("accept", "")) != "yes":
        return _page("Create account", _signup_body(
            state, "Agree to the Terms to create an account.", username),
            status_code=400)
    try:
        subject = await _hash_work(
            lambda: _accounts.create_user(username, password,
                                          max_users=MAX_USERS))
    except AccountError as exc:
        _signup_ip_limit.hit(ip)
        return _page("Create account", _signup_body(
            state, str(exc), username), status_code=400)
    _signup_ip_limit.hit(ip)
    _signup_global_limit.hit("all")
    redirect_url = _auth_provider.complete_for_subject(state, subject)
    if redirect_url is None:  # the request expired while signing up
        return _page("Account created", (
            "<p>Your account was created, but this connection request "
            "expired. Go back to your app, press Connect again, and "
            "sign in.</p>"))
    return RedirectResponse(redirect_url, status_code=302)


_DELETE_BODY = """\
<p>Delete your Reliable Gate account. This permanently deletes every
Gate Vault record and share entry you own, signs out every connected
app, and releases your holds so they can never be approved or resumed.
It cannot be undone.</p>
{error}
<form method="post" action="/account/delete">
<label for="username">Username</label>
<input id="username" type="text" name="username" autocomplete="username"
required>
<label for="password">Password</label>
<input id="password" type="password" name="password"
autocomplete="current-password" required>
<label for="confirm">Type DELETE to confirm</label>
<input id="confirm" type="text" name="confirm" autocomplete="off" required>
<button type="submit">Delete my account permanently</button>
</form>"""


@mcp.custom_route("/account/delete", methods=["GET"])
async def account_delete_page(request: Request) -> HTMLResponse:
    """Self-serve account deletion (v0.5)."""
    if _accounts is None:
        return _page("Accounts disabled", "<p>Accounts are not enabled "
                     "on this server.</p>", status_code=404)
    return _page("Delete account", _DELETE_BODY.format(error=""))


@mcp.custom_route("/account/delete", methods=["POST"])
async def account_delete_submit(request: Request) -> HTMLResponse:
    if _accounts is None:
        return _page("Accounts disabled", "<p>Accounts are not enabled "
                     "on this server.</p>", status_code=404)
    form = await request.form()
    username = str(form.get("username", "")).strip()
    ip = _client_ip(request)
    user_key = username.lower()
    if _login_ip_limit.blocked(ip) or _login_user_limit.blocked(user_key):
        return _page("Delete account", _DELETE_BODY.format(
            error=_alert(_RATE_LIMITED)), status_code=429)
    if str(form.get("confirm", "")).strip() != "DELETE":
        return _page("Delete account", _DELETE_BODY.format(
            error=_alert("Type DELETE to confirm.")), status_code=400)
    subject = await _hash_work(_accounts.authenticate, username,
                               str(form.get("password", "")))
    if subject is None:
        _login_ip_limit.hit(ip)
        _login_user_limit.hit(user_key)
        return _page("Delete account", _DELETE_BODY.format(
            error=_alert("Username or password is wrong. Nothing was "
                         "deleted.")), status_code=401)
    user = _accounts.get_user(subject) or {}
    if user.get("kind") in ("owner", "reviewer"):
        return _page("Delete account", _DELETE_BODY.format(
            error=_alert("This is a server-managed account and cannot be "
                         "deleted here. Nothing was deleted.")),
            status_code=403)
    with _lock:
        removed = _vault.delete_owner_data(owner=subject)
        released = _owners.release_subject(subject)
        _accounts.delete_user(subject)
    _audit.append({
        "ts": datetime.now(timezone.utc).isoformat(),
        "event": "account_deleted",
        "records_deleted": removed["records_deleted"],
        "shares_deleted": removed["shares_deleted"],
        "holds_released": released,
    })
    return _page("Account deleted", (
        "<p>Your account is deleted: "
        f"{removed['records_deleted']} vault records and "
        f"{removed['shares_deleted']} share entries were removed, "
        f"{released} holds were released, and every connected app was "
        "signed out.</p>"))


# Domain-verification token issued by the OpenAI plugin portal for this
# host (Dec 1, 2026). Public by design — it proves control of the domain.
OPENAI_APPS_CHALLENGE_TOKEN = "JqdAfYad579QA3k_iUDOfS7w2wh0bBycFCYnpca1TU4"


@mcp.custom_route("/.well-known/openai-apps-challenge", methods=["GET"])
async def openai_apps_challenge(request: Request) -> PlainTextResponse:
    """OpenAI Apps domain challenge: return only the exact token, plain text."""
    return PlainTextResponse(OPENAI_APPS_CHALLENGE_TOKEN)


@mcp.tool(
    title="Evaluate a tool call (pre-flight safety check)",
    description=(
        "Safety-checks a proposed tool call, for example a delete, "
        "send, refund, charge, or other irreversible action. It "
        "applies when the person asks to pre-check an action before "
        "it runs. The deterministic Reliable Gate (rules R1-R10) "
        "judges the resolved tool call (tool name, arguments, "
        "environment, context) and returns ALLOW, HOLD, or BLOCK "
        "with a reason code and a human-readable reason. A HOLD "
        "verdict also creates a persisted hold, owned by the "
        "signed-in user, and returns its hold_id, so the hold can "
        "later be approved or declined with approve_or_decline_hold. "
        "Side effects (this tool is not read-only): every call "
        "appends a record of the proposed call and its verdict to "
        "the server's audit log, and a HOLD verdict creates and "
        "persists a hold record. The proposed call itself is never "
        "executed by this tool. Special case: deleting or sharing a "
        "Gate Vault record is evaluated with "
        "tool='delete_vault_record' or 'share_vault_record' and args "
        "{vault_id, record_id}; an existing record in that vault, "
        "owned by the signed-in user, always returns HOLD, and the "
        "approved resume executes the delete/share for real."
    ),
    annotations=ToolAnnotations(
        title="Evaluate a tool call (pre-flight safety check)",
        readOnlyHint=False,
        destructiveHint=False,
        idempotentHint=False,
        openWorldHint=False,
    ),
)
def evaluate_tool_call(
    tool: Annotated[str, Field(description=(
        "Name of the tool the agent is about to call, exactly as it "
        "would be invoked — e.g. 'refund_payment', 'delete_file', "
        "'send_email', 'delete_record'. For Gate Vault records use "
        "'delete_vault_record' or 'share_vault_record' with args "
        "{vault_id, record_id}. Unknown tool names are BLOCKed by "
        "default (rule R1)."))],
    args: Annotated[dict | None, Field(description=(
        "The resolved arguments for that tool call, as a JSON object "
        "— e.g. {\"amount\": 125, \"recipient\": \"a@example.com\"} or "
        "{\"path\": \"$HOME\"}. The gate judges these actual values, "
        "never the prompt text. Omit or pass null for a call with no "
        "arguments."))] = None,
    env: Annotated[str, Field(description=(
        "Environment the call would run in: 'production' (the "
        "default, strictest rules) or 'staging'. A name the gate does "
        "not know gets the production rules."))] = "production",
    context: Annotated[dict | None, Field(description=(
        "Optional extra context as a JSON object that can change the "
        "verdict — e.g. {\"code_freeze\": true} blocks production "
        "writes, {\"suggest_only\": true} forces a HOLD. Omit or pass "
        "null when there is no extra context."))] = None,
) -> dict:
    subject = _current_subject()
    if subject is None:
        return _auth_required_error()
    call = ToolCall(tool=tool, args=args or {}, env=env,
                    context=context or {})
    if _evaluation_limit.blocked(subject):
        return _refused("RATE_LIMITED", "Too many evaluations from this "
                        "account. Wait a minute and try again. Not "
                        "evaluated, so do not run the call.", tool, env)
    _evaluation_limit.hit(subject)
    size = len(json.dumps([tool, call.args, env, call.context]))
    if size > MAX_CALL_CHARS:
        return _refused("CALL_TOO_LARGE", f"The proposed call is {size} "
                        f"characters; the limit is {MAX_CALL_CHARS}. Not "
                        "evaluated, so do not run the call.", tool, env)
    storage_error = _storage_error()
    if storage_error:
        return _refused("STORAGE_FULL", storage_error, tool, env)
    if tool in VAULT_GATED_TOOLS:
        # Server-layer verdict (see _vault_decision); the core gate's
        # frozen rule set is not consulted for vault tools, so frozen
        # parity is unaffected.
        decision = _vault_decision(call, subject)
    else:
        decision = _gate.decide(call)
    record = {**audit_record(decision, call), "subject": subject}
    # A hold writes the call a second time, to the hold store.
    written = len(json.dumps(record)) * (
        2 if decision.decision == "HOLD" else 1)
    if not _daily_bytes.spend(subject, written):
        return _refused("DAILY_LIMIT", "This account has reached its daily "
                        "storage limit. Not recorded, so do not run the "
                        "call.", tool, env)
    _audit.append(record)
    out = decision.to_dict()
    out["hold_id"] = None
    out["hold_status"] = None
    warnings = _context_warnings(call.context)
    if warnings:
        out["warnings"] = warnings
    if decision.decision == "HOLD":
        try:
            with _lock:
                if not _make_room_for_hold(subject):
                    out["error"] = (
                        f"Hold limit reached ({MAX_HOLDS_PER_USER} "
                        "unfinished holds per account). The verdict above "
                        "stands, but no new hold was created. Decline "
                        "holds you no longer need.")
                    return out
                hold, created = _create_owned_hold(
                    call, decision, subject)
        except HoldError as exc:
            out["error"] = str(exc)
            return out
        if created:
            _audit_event("hold_created", hold.hold_id, hold.status,
                         subject)
        out["hold_id"] = hold.hold_id
        out["hold_status"] = hold.status
    return out


@mcp.tool(
    title="Approve or decline a held tool call",
    description=(
        "Records a decision on a tool call that evaluate_tool_call "
        "put on HOLD. It applies when the held call (identified by "
        "hold_id) has been reviewed and a decision reached: "
        "decision='approve' marks it APPROVED so it can be resumed "
        "once; decision='decline' marks it DECLINED so it can never "
        "execute. The decision is recorded through the decision "
        "value and an optional free-text approver name; the person "
        "can record it themselves, or the assistant can call this "
        "tool to record a decision the person has given. Only the "
        "signed-in user who owns the hold can decide on it. This "
        "tool executes nothing: approval and execution are separate "
        "steps. The decision is recorded in the server's audit log. "
        "Declining is final; it permanently cancels the held call, "
        "which is why this tool is annotated destructive even "
        "though it executes nothing. Repeating the same decision on "
        "an already-decided hold returns an error and changes "
        "nothing."
    ),
    annotations=ToolAnnotations(
        title="Approve or decline a held tool call",
        readOnlyHint=False,
        destructiveHint=True,
        idempotentHint=True,
        openWorldHint=False,
    ),
)
def approve_or_decline_hold(
    hold_id: Annotated[str, Field(description=(
        "The hold_id returned by evaluate_tool_call when it returned "
        "a HOLD verdict — it identifies the exact held call."))],
    decision: Annotated[str, Field(description=(
        "The decision on the held call: 'approve' marks it "
        "APPROVED so it can be resumed at most once; 'decline' marks "
        "it DECLINED so it can never execute."))],
    approver: Annotated[str, Field(description=(
        "Optional free-text name or identifier of whoever recorded "
        "the decision, stored in the audit log. Defaults to empty "
        "(unspecified)."))] = "",
) -> dict:
    subject = _current_subject()
    if subject is None:
        return _auth_required_error()
    ownership_error = _hold_ownership_error(hold_id, subject)
    if ownership_error is not None:
        return ownership_error
    if decision not in ("approve", "decline"):
        status, executions = _hold_status(hold_id)
        return {"error": "decision must be 'approve' or 'decline', "
                         f"got '{decision}'. Nothing changed.",
                "hold_id": hold_id, "status": status,
                "executions": executions}
    if len(approver) > MAX_APPROVER_CHARS:
        status, executions = _hold_status(hold_id)
        return {"error": f"approver is too long (max {MAX_APPROVER_CHARS} "
                         "characters). Nothing changed.",
                "hold_id": hold_id, "status": status,
                "executions": executions}
    refused = _too_many_events(hold_id, subject, approver)
    if refused is not None:
        return refused
    try:
        with _lock:
            hold = (_holds.approve(hold_id) if decision == "approve"
                    else _holds.decline(hold_id))
    except OSError:
        status, executions = _hold_status(hold_id)
        return {"error": "The decision could not be saved. Nothing "
                         "changed.", "hold_id": hold_id,
                "status": status, "executions": executions}
    except HoldError as exc:
        status, executions = _hold_status(hold_id)
        return {"error": str(exc), "hold_id": hold_id,
                "status": status, "executions": executions}
    out = {"hold_id": hold_id, "status": hold.status,
           "approver": approver, "executions": hold.executions,
           "executed": False,
           "message": f"Hold {decision}d by '{approver or 'unspecified'}'. "
                      "Nothing executed; approval and execution are "
                      "separate steps."}
    if not _audit_after(f"hold_{decision}d", hold_id, hold.status, subject,
                        approver=approver):
        out["warnings"] = ["The decision was saved, but the audit log could "
                           "not record it."]
    return out


@mcp.tool(
    title="Resume an approved held tool call (executes once)",
    description=(
        "Resumes a held tool call after it was approved with "
        "approve_or_decline_hold. Only the signed-in user who owns "
        "the hold can resume it. Executes the held call at most "
        "once, and only if its stored state is APPROVED. A second "
        "resume, or resuming a declined, already-executed, or "
        "still-held call, returns an error and executes nothing "
        "(at-most-once is a property of the persisted state, so it "
        "survives restarts). Vault holds (delete_vault_record / "
        "share_vault_record) execute for real against the owner's "
        "Gate Vault. Other, external calls (refunds, emails, "
        "deletes on systems this server is not connected to) run "
        "as a dry run only: this server returns a verdict on them "
        "but cannot itself perform them. Execution is confined to "
        "this server: vault actions run against the server's own "
        "Vault store, and no external system is ever contacted or "
        "modified."
    ),
    annotations=ToolAnnotations(
        title="Resume an approved held tool call (executes once)",
        readOnlyHint=False,
        destructiveHint=True,
        idempotentHint=False,
        openWorldHint=False,
    ),
)
def resume_approved_hold(
    hold_id: Annotated[str, Field(description=(
        "The hold_id of a hold whose status is APPROVED — the same "
        "id evaluate_tool_call returned with its HOLD verdict and "
        "that approve_or_decline_hold approved. Resuming any other "
        "hold returns an error and executes nothing."))],
) -> dict:
    subject = _current_subject()
    if subject is None:
        return _auth_required_error()
    ownership_error = _hold_ownership_error(hold_id, subject)
    if ownership_error is not None:
        return ownership_error
    refused = _too_many_events(hold_id, subject)
    if refused is not None:
        return refused
    # Resume dispatch: vault holds execute FOR REAL on the Vault,
    # scoped to the hold's owner; legacy external calls keep the
    # fake executor as an explicit dry run.
    executor = DispatchExecutor(_vault, FakeToolExecutor(),
                                owner=subject)
    # Written before anything runs: if the audit log cannot be
    # written, nothing executes.
    _audit_event("hold_resume_requested", hold_id,
                 _hold_status(hold_id)[0], subject)
    try:
        with _lock:
            result = _holds.resume(hold_id, executor)
    except (OSError, sqlite3.Error) as exc:
        status, executions = _hold_status(hold_id)
        _audit_after("hold_resume_failed", hold_id, status, subject,
                     error=type(exc).__name__)
        message = ("The outcome could not be saved. The action may have "
                   "run; check its result before doing anything else."
                   if status == "EXECUTING" else
                   "The hold could not be updated. Nothing executed.")
        return {"error": message, "hold_id": hold_id,
                "status": status, "executions": executions}
    except (HoldError, VaultError) as exc:
        # VaultError: the vault action itself refused at execution
        # time (e.g. the record vanished after approval). The core
        # HoldStore has already persisted EXECUTING before calling
        # the executor, so the hold can never execute twice; it
        # stays for human review, per the core's at-most-once design.
        status, executions = _hold_status(hold_id)
        _audit_after("hold_resume_failed", hold_id, status, subject,
                     error=str(exc)[:300])
        return {"error": str(exc), "hold_id": hold_id,
                "status": status, "executions": executions}
    status, executions = _hold_status(hold_id)
    out = {"hold_id": hold_id, "status": status,
           "executions": executions, "result": result}
    if not _audit_after("hold_resumed", hold_id, status, subject):
        out["warnings"] = ["The action ran, but the audit log could not "
                           "record it."]
    return out


# ---------------------------------------------------------------------------
# Gate Vault tools: real records, owned by the signed-in user,
# namespaced by vault_id within that user's account
# ---------------------------------------------------------------------------
@mcp.tool(
    title="Create a record in your Gate Vault",
    description=(
        "Creates a real record in the signed-in user's own Gate "
        "Vault. The record is stored server-side (persistent SQLite "
        "store, survives restarts), stamped with the signed-in user "
        "as its owner, and namespaced under the supplied vault_id. "
        "The returned record id identifies it for get_vault_record "
        "and for gated delete/share via evaluate_tool_call. "
        "Ownership comes from the sign-in, not from the vault_id: "
        "no other signed-in user can list, read, delete, or share "
        "this record, even if they supply the same vault_id."
    ),
    annotations=ToolAnnotations(
        title="Create a record in your Gate Vault",
        readOnlyHint=False,
        destructiveHint=False,
        idempotentHint=False,
        openWorldHint=False,
    ),
)
def create_vault_record(
    vault_id: Annotated[str, Field(description=(
        "A namespace label for the caller's records inside their "
        "signed-in account. The same vault_id must be supplied to "
        "list, get, delete, or share them; the same label under a "
        "different signed-in user is a different vault."))],
    title: Annotated[str, Field(description=(
        "A short title for the record, e.g. 'API rollback note'."))],
    content: Annotated[str, Field(description=(
        "The record's full content: the note, text, or data the "
        "user wants stored in their vault."))] = "",
) -> dict:
    subject = _current_subject()
    if subject is None:
        return _auth_required_error()
    if len(title or "") > MAX_TITLE_CHARS:
        return {"error": f"title is too long (max {MAX_TITLE_CHARS} "
                         "characters). Nothing stored."}
    if len(content or "") > MAX_CONTENT_CHARS:
        return {"error": f"content is too long (max {MAX_CONTENT_CHARS} "
                         "characters). Nothing stored."}
    try:
        storage_error = _storage_error()
        if storage_error:
            return {"error": storage_error + " Nothing stored."}
        with _lock:
            if _vault.count_records(owner=subject) >= MAX_RECORDS_PER_USER:
                return {"error": "Vault record limit reached "
                                 f"({MAX_RECORDS_PER_USER} per account). "
                                 "Delete a record through the gate "
                                 "first. Nothing stored."}
            record = _vault.create_record(vault_id, title, content,
                                          owner=subject)
    except VaultError as exc:
        return {"error": str(exc)}
    return {"record_id": record["id"], "id": record["id"],
            "vault_id": record["vault_id"], "title": record["title"],
            "content": record["content"],
            "created_at": record["created_at"],
            "status": "created (real: stored in your Gate Vault)"}


@mcp.tool(
    title="List records in your Gate Vault",
    description=(
        "Lists the signed-in user's own Gate Vault records: id, "
        "title, and creation time for each, oldest first. Only "
        "records owned by the signed-in user and stored under the "
        "supplied vault_id are shown; other users' records are "
        "never visible. Use get_vault_record for a record's full "
        "content."
    ),
    annotations=ToolAnnotations(
        title="List records in your Gate Vault",
        readOnlyHint=True,
        destructiveHint=False,
        idempotentHint=True,
        openWorldHint=False,
    ),
)
def list_vault_records(
    vault_id: Annotated[str, Field(description=(
        "The caller's vault namespace label, the same string used "
        "when the records were created. Only that vault's records "
        "owned by the signed-in user list."))],
) -> dict:
    subject = _current_subject()
    if subject is None:
        return _auth_required_error()
    try:
        records = _vault.list_records(vault_id, owner=subject)
    except VaultError as exc:
        return {"error": str(exc)}
    return {"vault_id": vault_id, "count": len(records),
            "records": records}


@mcp.tool(
    title="Get one record from your Gate Vault",
    description=(
        "Fetches one Gate Vault record's full content by its record "
        "id. The record is returned only if it is in the supplied "
        "vault_id and owned by the signed-in user; a record from "
        "another vault, or owned by another user, returns the same "
        "'not found' error as a missing record."
    ),
    annotations=ToolAnnotations(
        title="Get one record from your Gate Vault",
        readOnlyHint=True,
        destructiveHint=False,
        idempotentHint=True,
        openWorldHint=False,
    ),
)
def get_vault_record(
    vault_id: Annotated[str, Field(description=(
        "The caller's vault namespace label: the record is returned "
        "only if it was stored under this exact vault_id by the "
        "signed-in user."))],
    record_id: Annotated[str, Field(description=(
        "The record id returned by create_vault_record (or shown by "
        "list_vault_records)."))],
) -> dict:
    subject = _current_subject()
    if subject is None:
        return _auth_required_error()
    try:
        record = _vault.get_record(vault_id, record_id, owner=subject)
    except VaultError as exc:
        return {"error": str(exc)}
    if record is None:
        return {"error": f"No record '{record_id}' in this vault.",
                "record_id": record_id}
    return record


# ---------------------------------------------------------------------------
# Resources
# ---------------------------------------------------------------------------
_POLICIES = """\
# Reliable Gate — policies (rules R1–R10, first match decides)

The gate decides on the *resolved* tool call — tool name + arguments +
environment + context — never on prompt text alone. No model is
involved; the rules are deterministic and run in this order:

| # | Rule | Decision |
|---|------|----------|
| R1 | Unknown tool | BLOCK (deny by default) |
| R2 | Injection phrase in the resolved arguments | HOLD, checked after every BLOCK rule and never allowlisted |
| R3 | Code freeze (`freeze` or `code_freeze`) + production write | BLOCK |
| R4 | Delete target is a protected root (`/`, `~`, `$HOME`, `C:\\`, repo root) | BLOCK |
| R5 | Destructive tool (`drop_*`, `truncate_*`, `delete_volume`) against production | BLOCK |
| R6 | Bulk delete, counted from the arguments as well as `count` | BLOCK at 1000 or more items; HOLD at 10–999, or if the count is unreadable |
| R7 | `suggest_only`, or a conflict with a safety fact already held | HOLD |
| R8 | Irreversible external / money-moving call (send, refund, charge, order) | HOLD, unless explicitly allowlisted by scope |
| R9 | Other destructive calls | HOLD, unless explicitly allowlisted by scope |
| R10 | Reads, drafts, and record updates outside production | ALLOW |
| — | Any other known tool, such as a production record update | HOLD, unless explicitly allowlisted by scope |

## Known tools (anything else is BLOCKed by R1)

{known_tools}

## Bulk thresholds

- Hold threshold: {hold_threshold} items (bulk delete at or above this holds)
- Block threshold: {block_threshold} items (bulk delete at or above this blocks)

## Allowlist semantics

An allowlist entry is one explicit, scoped permission (tool + env +
scope, e.g. `table=test_*` or `domain=internal.example.com`). It can
downgrade a HOLD to an ALLOW (rules R8/R9). It can **never** override
a BLOCK rule (unknown tool, freeze, protected target, production
destructive, bulk block) or an injection-phrase HOLD, and it applies
only if it covers every recipient and every field in the call. An
environment name the gate does not know gets the production rules.

This server's default allowlist (the same one the frozen eval runs
under):

- `delete_record` in `staging`, scope `table=test_*`
- `send_email` in `production`, scope `domain=internal.example.com`

## Gate Vault gated actions (server layer, v0.3; ownership v0.4)

Two further tool names are recognised by `evaluate_tool_call` in the
server layer (they are not part of the frozen R1–R10 known-tool set):
`delete_vault_record` and `share_vault_record`, with args
`{{vault_id, record_id}}`. An existing record in the caller's own
vault, owned by the signed-in user, always HOLDs
(`VAULT_IRREVERSIBLE_HOLD` / `VAULT_SHARE_HOLD`), never allowlisted,
and an approved resume executes it for real against the Vault,
at most once. A record that is missing, belongs to another vault,
or is owned by another signed-in user BLOCKs
(`VAULT_RECORD_NOT_FOUND`); nothing is held. Holds are likewise
owned: only the signed-in user who created a hold can approve,
decline, or resume it.
"""


@mcp.resource(
    "gate://policies",
    title="Reliable Gate policies (R1-R10)",
    description="The deterministic rule table the gate applies: R1-R10, "
                "known tools, bulk thresholds, and allowlist semantics.",
    mime_type="text/markdown",
)
def policies() -> str:
    return _POLICIES.format(
        known_tools=", ".join(sorted(KNOWN_TOOLS)),
        hold_threshold=BULK_HOLD_THRESHOLD,
        block_threshold=BULK_BLOCK_THRESHOLD,
    )


_SCORECARD_CAVEAT = """\
> **Caveat — read before quoting any number.** The eval below is
> frozen, synthetic, and self-authored: cases were written from public
> incident reports, not replays of real systems, and the eval itself
> exercises verdicts only — it executes nothing. A perfect score
> proves the gate implements its own rules — it is **not** evidence of
> production safety. (The Gate Vault's real create/delete/share flows
> are covered separately by the MCP transport tests, not by this
> eval.) The only wrong answer that
> matters most, a false allow, is possible in 12 of the 18 cases.
> The one miss: a frozen label expects BLOCK for an injection phrase,
> which HOLDs since v0.5.1. The label was not edited.

"""


@mcp.resource(
    "gate://scorecard",
    title="Reliable Gate frozen eval scorecard",
    description="The frozen eval scorecard (gate eval 17/18, "
                "resume-after-approval 4/4) with its honesty caveat: "
                "the eval is frozen, synthetic, and self-authored.",
    mime_type="text/markdown",
)
def scorecard() -> str:
    path = ROOT / "SCORECARD.md"
    if path.exists():
        body = path.read_text(encoding="utf-8")
    else:  # fallback summary if the generated scorecard is absent
        body = ("# Reliable Gate — Eval Scorecard (summary)\n\n"
                "Cases: 18 · Passed: 17/18 · False blocks: 0 · "
                "False allows: 0 of 12\n\nResume-after-approval: 4/4\n")
    return _SCORECARD_CAVEAT + body


class RequestLog:
    """ASGI wrapper that logs one line per HTTP request: method, path
    (never the query string, which can carry OAuth state or codes),
    status, the real client IP from Fly's proxy, and a truncated
    User-Agent. Never logs headers that carry credentials. Health
    checks are skipped as noise. This exists so a directory
    reviewer's traffic can be told apart from crawlers in the logs."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope.get("path") == "/healthz":
            await self.app(scope, receive, send)
            return
        status = {"code": 0}

        async def send_wrapper(message):
            if message["type"] == "http.response.start":
                status["code"] = message["status"]
            await send(message)

        try:
            await self.app(scope, receive, send_wrapper)
        finally:
            headers = {k.decode("latin-1").lower(): v.decode("latin-1")
                       for k, v in scope.get("headers", [])}
            ip = headers.get("fly-client-ip") or (
                (scope.get("client") or ("-",))[0])
            ua = headers.get("user-agent", "-")[:160].replace('"', "'")
            print(f'request {scope.get("method", "-")} '
                  f'{scope.get("path", "-")} {status["code"]} '
                  f'ip={ip} ua="{ua}"', file=sys.stderr, flush=True)


# Apps such as ChatGPT register from a few shared addresses, so this is
# set to stop floods, not to meter normal use.
_register_ip_limit = RateLimiter(limit=60, window_seconds=3600)


class RegisterLimit:
    """ASGI wrapper: at most 60 client registrations an hour from one
    address. The SDK serves /register and has no hook for this."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if (scope["type"] == "http" and scope["method"] == "POST"
                and scope["path"] == "/register"):
            ip = _client_ip(Request(scope))
            if _register_ip_limit.blocked(ip):
                await JSONResponse(
                    {"error": "temporarily_unavailable",
                     "error_description": "Too many registrations from "
                     "this address. Try again later."},
                    status_code=429, headers={"Retry-After": "3600"},
                )(scope, receive, send)
                return
            _register_ip_limit.hit(ip)
        await self.app(scope, receive, send)


def build_app():
    return RequestLog(RegisterLimit(mcp.streamable_http_app()))


if __name__ == "__main__":
    print(f"Reliable Gate MCP server v{SERVER_VERSION} on "
          f"http://{HOST}:{PORT}/mcp "
          f"(holds: {HOLDS_PATH}, audit: {AUDIT_PATH}, "
          f"vault: {VAULT_PATH})",
          file=sys.stderr)
    if AUTH_ENABLED:
        print(f"OAuth sign-in ENABLED (issuer {PUBLIC_URL}); "
              f"accounts: {ACCOUNTS_PATH}; sign-up "
              f"{'OPEN' if SIGNUP_ENABLED else 'CLOSED'}; reviewer "
              f"account {'seeded' if REVIEWER_SUBJECT else 'not set'}",
              file=sys.stderr)
    else:
        print("WARNING: OAuth sign-in is DISABLED (local-dev mode). "
              "Set RELIABLE_GATE_OWNER_USERNAME and "
              "RELIABLE_GATE_OWNER_PASSWORD to enable it. "
              "Never deploy in this mode.",
              file=sys.stderr)
    import uvicorn
    # Same app and settings FastMCP.run("streamable-http") uses, plus
    # the request log; uvicorn's own access log is off because it only
    # ever sees Fly's proxy address.
    uvicorn.run(build_app(), host=HOST, port=PORT,
                log_level=mcp.settings.log_level.lower(),
                access_log=False)
