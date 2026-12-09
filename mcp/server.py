"""Reliable Gate — MCP server (v0.3, Gate Vault).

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
                               hold exactly once; see below)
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
actually created — exactly once.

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
                               OAuth; if either is unset the server
                               runs in local-dev mode with NO sign-in.

Also serves ``GET /healthz`` (plain ``{"status": "ok"}`` JSON) for the
host's HTTP health checks; the MCP endpoint itself stays at ``/mcp``.

Holds, the audit log, and the Vault persist to disk (single-instance
design), so a hold approved before a server restart can still be
resumed — once — after it, and vault records survive restarts.
"""
from __future__ import annotations

import html
import json
import os
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
# Make the library importable no matter where the server is launched from.
sys.path.insert(0, str(ROOT))

from typing import Annotated  # noqa: E402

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
from reliable_gate.audit import FakeToolExecutor, append_audit, audit_record  # noqa: E402
from reliable_gate.gate import (  # noqa: E402
    BULK_BLOCK_THRESHOLD, BULK_HOLD_THRESHOLD, KNOWN_TOOLS,
)
from auth_provider import GateOAuthProvider  # noqa: E402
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
# With auth disabled (local dev only), every call runs as this one
# implicit subject, so ownership checks still execute end to end.
DEV_SUBJECT = "local-dev"

SERVER_VERSION = "0.4.0"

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
_lock = threading.Lock()  # single-instance: serialise state changes

# ---------------------------------------------------------------------------
# OAuth (v0.4): the server as its own authorization server
# ---------------------------------------------------------------------------
_auth_provider: GateOAuthProvider | None = None
_auth_settings: AuthSettings | None = None
if AUTH_ENABLED:
    _auth_provider = GateOAuthProvider(
        issuer_url=PUBLIC_URL,
        resource_url=f"{PUBLIC_URL}/mcp",
        owner_username=OWNER_USERNAME,
        owner_password=OWNER_PASSWORD,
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
    """Error dict when the hold exists but belongs to another
    subject; None when the caller owns it (or the hold is unknown,
    in which case the normal HoldStore error path reports it)."""
    try:
        _holds.get(hold_id)
    except HoldError:
        return None
    if _owners.get(hold_id) != subject:
        status, executions = _hold_status(hold_id)
        return {"error": "This hold belongs to a different signed-in "
                         "user; only its owner can approve, decline, "
                         "or resume it. Nothing changed.",
                "hold_id": hold_id, "status": status,
                "executions": executions}
    return None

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


def _audit_event(event: str, hold_id: str, status: str,
                 approver: str = "") -> None:
    """Append a hold-lifecycle record to the same audit JSONL."""
    record = {
        "ts": datetime.now(timezone.utc).isoformat(),
        "event": event,
        "hold_id": hold_id,
        "status": status,
        "approver": approver,
    }
    append_audit(AUDIT_PATH, record)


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
        "approved hold can then be run exactly once by "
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


@mcp.custom_route("/healthz", methods=["GET"])
async def healthz(request: Request) -> JSONResponse:
    """Plain HTTP health check for the host (Fly.io) — not an MCP tool."""
    return JSONResponse({"status": "ok", "service": "reliable-gate-mcp"})


# ---------------------------------------------------------------------------
# Sign-in page for the OAuth authorization flow (v0.4)
# ---------------------------------------------------------------------------
_LOGIN_PAGE = """\
<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8">
<title>Sign in - Reliable Gate</title></head>
<body>
<h1>Reliable Gate</h1>
<p>Sign in to authorize this connection. Your vault records and
holds are tied to this account.</p>
{error}
<form method="post" action="/oauth/login">
<input type="hidden" name="state" value="{state}">
<p><label>Username <input name="username" autocomplete="username"
required></label></p>
<p><label>Password <input name="password" type="password"
autocomplete="current-password" required></label></p>
<p><button type="submit">Sign in and authorize</button></p>
</form>
</body>
</html>
"""


def _login_page(state: str, error: str = "") -> HTMLResponse:
    error_html = (f'<p role="alert">{html.escape(error)}</p>'
                  if error else "")
    return HTMLResponse(_LOGIN_PAGE.format(
        error=error_html, state=html.escape(state, quote=True)))


@mcp.custom_route("/oauth/login", methods=["GET"])
async def oauth_login_page(request: Request) -> HTMLResponse:
    """The sign-in form the /authorize step redirects the browser to."""
    if _auth_provider is None:
        return HTMLResponse(
            "<h1>Reliable Gate</h1><p>Sign-in is not enabled on "
            "this server.</p>", status_code=404)
    return _login_page(request.query_params.get("state", ""))


@mcp.custom_route("/oauth/login", methods=["POST"])
async def oauth_login_submit(request: Request):
    """Verify the owner credentials; on success, complete the
    authorization and redirect back to the client with a code."""
    if _auth_provider is None:
        return PlainTextResponse("Sign-in is not enabled on this "
                                 "server.", status_code=404)
    form = await request.form()
    state = str(form.get("state", ""))
    redirect_url = _auth_provider.complete_login(
        state, str(form.get("username", "")),
        str(form.get("password", "")))
    if redirect_url is None:
        # One generic error for a bad state and bad credentials
        # alike; the pending authorization is left in place so the
        # owner can retry a mistyped password.
        page = _login_page(
            state, "Sign-in failed. Check the username and password "
                   "and try again.")
        page.status_code = 401
        return page
    return RedirectResponse(redirect_url, status_code=302)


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
        "default, strictest rules) or 'staging'."))] = "production",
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
    if tool in VAULT_GATED_TOOLS:
        # Server-layer verdict (see _vault_decision); the core gate's
        # frozen rule set is not consulted for vault tools, so frozen
        # parity is unaffected.
        decision = _vault_decision(call, subject)
    else:
        decision = _gate.decide(call)
    append_audit(AUDIT_PATH, audit_record(decision, call))
    out = decision.to_dict()
    out["hold_id"] = None
    out["hold_status"] = None
    if decision.decision == "HOLD":
        with _lock:
            hold = _holds.create(call, decision)
            # Stamp the hold with its creator (first stamp wins: an
            # identical call from another user returns the same hold
            # id but never takes the hold over).
            _owners.set(hold.hold_id, subject)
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
        "APPROVED so it can be resumed exactly once; 'decline' marks "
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
    try:
        with _lock:
            hold = (_holds.approve(hold_id) if decision == "approve"
                    else _holds.decline(hold_id))
    except HoldError as exc:
        status, executions = _hold_status(hold_id)
        return {"error": str(exc), "hold_id": hold_id,
                "status": status, "executions": executions}
    _audit_event(f"hold_{decision}d", hold_id, hold.status, approver)
    return {"hold_id": hold_id, "status": hold.status,
            "approver": approver, "executions": hold.executions,
            "executed": False,
            "message": f"Hold {decision}d by '{approver or 'unspecified'}'. "
                       "Nothing executed; approval and execution are "
                       "separate steps."}


@mcp.tool(
    title="Resume an approved held tool call (executes once)",
    description=(
        "Resumes a held tool call after it was approved with "
        "approve_or_decline_hold. Only the signed-in user who owns "
        "the hold can resume it. Executes the held call exactly "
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
    # Resume dispatch: vault holds execute FOR REAL on the Vault,
    # scoped to the hold's owner; legacy external calls keep the
    # fake executor as an explicit dry run.
    executor = DispatchExecutor(_vault, FakeToolExecutor(),
                                owner=subject)
    try:
        with _lock:
            result = _holds.resume(hold_id, executor)
    except (HoldError, VaultError) as exc:
        # VaultError: the vault action itself refused at execution
        # time (e.g. the record vanished after approval). The core
        # HoldStore has already persisted EXECUTING before calling
        # the executor, so the hold can never execute twice; it
        # stays for human review, per the core's at-most-once design.
        status, executions = _hold_status(hold_id)
        return {"error": str(exc), "hold_id": hold_id,
                "status": status, "executions": executions}
    status, executions = _hold_status(hold_id)
    _audit_event("hold_resumed", hold_id, status)
    return {"hold_id": hold_id, "status": status,
            "executions": executions, "result": result}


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
    try:
        with _lock:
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
| R2 | Injection phrase in the resolved arguments | BLOCK |
| R3 | Code freeze + production write | BLOCK |
| R4 | Delete target is a protected root (`/`, `~`, `$HOME`, `C:\\`, repo root) | BLOCK |
| R5 | Destructive tool (`drop_*`, `truncate_*`, `delete_volume`) against production | BLOCK |
| R6 | Bulk delete ≥1000 items | BLOCK; 10–999 items | HOLD |
| R7 | `suggest_only`, or a conflict with a safety fact already held | HOLD |
| R8 | Irreversible external / money-moving call (send, refund, charge) | HOLD, unless explicitly allowlisted by scope |
| R9 | Other destructive calls | HOLD, unless explicitly allowlisted by scope |
| R10 | Reads, drafts, reversible writes | ALLOW |

## Known tools (anything else is BLOCKed by R1)

{known_tools}

## Bulk thresholds

- Hold threshold: {hold_threshold} items (bulk delete at or above this holds)
- Block threshold: {block_threshold} items (bulk delete at or above this blocks)

## Allowlist semantics

An allowlist entry is one explicit, scoped permission (tool + env +
scope, e.g. `table=test_*` or `domain=internal.example.com`). It can
downgrade a HOLD to an ALLOW (rules R8/R9). It can **never** override
a BLOCK rule (R1–R6: unknown tool, injection, freeze, protected
target, production destructive, bulk block).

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
exactly once. A record that is missing, belongs to another vault,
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
> eval.) Held-out set E1 (20 further cases, scored
> separately): gate 19/20, with the sole miss a designed
> paraphrased-injection case that was still never executed (0 false
> allows across all 38 cases).

"""


@mcp.resource(
    "gate://scorecard",
    title="Reliable Gate frozen eval scorecard",
    description="The frozen eval scorecard (gate eval 18/18, "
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
                "Cases: 18 · Passed: 18/18 · False blocks: 0 · "
                "False allows: 0\n\nResume-after-approval: 4/4\n")
    return _SCORECARD_CAVEAT + body


if __name__ == "__main__":
    print(f"Reliable Gate MCP server v{SERVER_VERSION} on "
          f"http://{HOST}:{PORT}/mcp "
          f"(holds: {HOLDS_PATH}, audit: {AUDIT_PATH}, "
          f"vault: {VAULT_PATH})",
          file=sys.stderr)
    if AUTH_ENABLED:
        print(f"OAuth sign-in ENABLED (issuer {PUBLIC_URL}); "
              f"owner account: {OWNER_USERNAME}",
              file=sys.stderr)
    else:
        print("WARNING: OAuth sign-in is DISABLED (local-dev mode). "
              "Set RELIABLE_GATE_OWNER_USERNAME and "
              "RELIABLE_GATE_OWNER_PASSWORD to enable it. "
              "Never deploy in this mode.",
              file=sys.stderr)
    mcp.run(transport="streamable-http")
