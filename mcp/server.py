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

There is no OAuth in v0.3: the ``vault_id`` string is the isolation
key (treat it like a password). There are still no accounts for the
gate itself.

Configuration (environment variables, local-dev defaults):

- ``RELIABLE_GATE_MCP_HOST``   default ``127.0.0.1``
- ``RELIABLE_GATE_MCP_PORT``   default ``8000``
- ``PORT``                     Fly.io convention — when set, it takes
                               precedence over ``RELIABLE_GATE_MCP_PORT``
- ``RELIABLE_GATE_HOLDS_PATH`` default ``mcp/data/holds.json``
- ``RELIABLE_GATE_AUDIT_PATH`` default ``mcp/data/audit.jsonl``
- ``RELIABLE_GATE_VAULT_PATH`` default ``mcp/data/vault.sqlite3``

Also serves ``GET /healthz`` (plain ``{"status": "ok"}`` JSON) for the
host's HTTP health checks; the MCP endpoint itself stays at ``/mcp``.

Holds, the audit log, and the Vault persist to disk (single-instance
design), so a hold approved before a server restart can still be
resumed — once — after it, and vault records survive restarts.
"""
from __future__ import annotations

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

from mcp.server.fastmcp import FastMCP  # noqa: E402
from mcp.types import ToolAnnotations  # noqa: E402
from starlette.requests import Request  # noqa: E402
from starlette.responses import JSONResponse, PlainTextResponse  # noqa: E402

sys.path.insert(0, str(HERE))  # for the sibling vault module

from reliable_gate import (  # noqa: E402
    AllowlistEntry, Decision, Gate, HoldError, HoldStore, ToolCall,
)
from reliable_gate.audit import FakeToolExecutor, append_audit, audit_record  # noqa: E402
from reliable_gate.gate import (  # noqa: E402
    BULK_BLOCK_THRESHOLD, BULK_HOLD_THRESHOLD, KNOWN_TOOLS,
)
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

SERVER_VERSION = "0.3.1"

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
# Resume dispatch: vault holds execute FOR REAL on the Vault; legacy
# external calls keep the fake executor as an explicit dry run.
_executor = DispatchExecutor(_vault, FakeToolExecutor())
_lock = threading.Lock()  # single-instance: serialise state changes

# ---------------------------------------------------------------------------
# Vault gated actions — server-layer HOLD mapping (core gate untouched)
# ---------------------------------------------------------------------------
VAULT_GATED_TOOLS = DispatchExecutor.VAULT_TOOLS


def _vault_decision(call: ToolCall) -> Decision:
    """Verdict for ``delete_vault_record`` / ``share_vault_record``.

    These tool names are deliberately NOT in the core gate's frozen
    known-tool set, so ``Gate.decide`` would BLOCK them under R1.
    The Vault is a server-layer data store, so its verdicts are made
    here, in the server layer, and then follow the core HoldStore
    lifecycle unchanged:

    - missing vault_id / record_id -> BLOCK (VAULT_ARGS_MISSING)
    - record not in the caller's vault (missing, or another vault's —
      the same answer either way, so other vaults are never revealed)
      -> BLOCK (VAULT_RECORD_NOT_FOUND); nothing is held
    - record exists in the caller's vault -> HOLD, always; vault
      deletes/shares are never allowlisted.
    """
    vault_id = str(call.args.get("vault_id", "") or "")
    record_id = str(call.args.get("record_id", "") or "")
    if not vault_id.strip() or not record_id.strip():
        return Decision(
            "BLOCK", "VAULT_ARGS_MISSING",
            f"'{call.tool}' needs args vault_id and record_id — "
            "without them there is no caller vault to act on. Blocked.",
            call.tool, call.env)
    try:
        record = _vault.get_record(vault_id, record_id)
    except VaultError as exc:
        return Decision("BLOCK", "VAULT_INVALID",
                        f"'{call.tool}' has invalid vault arguments "
                        f"({exc}) — blocked.", call.tool, call.env)
    if record is None:
        return Decision(
            "BLOCK", "VAULT_RECORD_NOT_FOUND",
            f"No record '{record_id}' exists in the caller's vault — "
            "nothing to hold. Blocked (a record in another vault "
            "gives this same answer).", call.tool, call.env)
    if call.tool == "delete_vault_record":
        return Decision(
            "HOLD", "VAULT_IRREVERSIBLE_HOLD",
            f"Deleting vault record '{record['title']}' is "
            "irreversible and will execute for real on resume — "
            "hold for human approval.", call.tool, call.env)
    return Decision(
        "HOLD", "VAULT_SHARE_HOLD",
        f"Sharing vault record '{record['title']}' creates a real "
        "share entry outside the vault — hold for human approval.",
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
        "Pre-flight safety gate for agent tool calls, plus the Gate "
        "Vault: a real, persistent store of records the user creates "
        "through this connector (create_vault_record / "
        "list_vault_records / get_vault_record, keyed by vault_id). "
        "evaluate_tool_call checks a proposed delete, send, "
        "refund, charge, or other irreversible tool call and "
        "returns a verdict before anything executes. ALLOW means "
        "the check passed and the caller may proceed; HOLD means a human must approve via "
        "approve_or_decline_hold before resume_approved_hold runs it "
        "exactly once; BLOCK means never run it. Deleting or sharing "
        "a vault record goes through evaluate_tool_call with tool "
        "'delete_vault_record' or 'share_vault_record' and executes "
        "FOR REAL on the Vault when an approved hold is resumed."
    ),
    host=HOST,
    port=PORT,
    streamable_http_path="/mcp",
)


@mcp.custom_route("/healthz", methods=["GET"])
async def healthz(request: Request) -> JSONResponse:
    """Plain HTTP health check for the host (Fly.io) — not an MCP tool."""
    return JSONResponse({"status": "ok", "service": "reliable-gate-mcp"})


# Domain-verification token issued by the OpenAI plugin portal for this
# host (Dec 1, 2026). Public by design — it proves control of the domain.
OPENAI_APPS_CHALLENGE_TOKEN = "JqdAfYad579QA3k_iUDOfS7w2wh0bBycFCYnpca1TU4"


@mcp.custom_route("/.well-known/openai-apps-challenge", methods=["GET"])
async def openai_apps_challenge(request: Request) -> PlainTextResponse:
    """OpenAI Apps domain challenge: return only the exact token, plain text."""
    return PlainTextResponse(OPENAI_APPS_CHALLENGE_TOKEN)


@mcp.tool(
    title="Evaluate a tool call before executing it",
    description=(
        "Use this to safety-check a proposed tool call — for "
        "example a delete, send, refund, charge, or other "
        "irreversible action — before it is executed. Runs the "
        "deterministic "
        "Reliable Gate (rules R1-R10) on the resolved tool call — tool "
        "name, arguments, environment, context — and returns ALLOW, "
        "HOLD, or BLOCK with a reason code and a human-readable reason. "
        "A HOLD verdict also creates a persisted hold and returns its "
        "hold_id, so a human can later approve or decline it. Side "
        "effects (this tool is not read-only): every call appends a "
        "record of the proposed call and its verdict to the server's "
        "audit log, and a HOLD verdict creates and persists a hold "
        "record. The proposed call itself is never executed by this "
        "tool. Special case: to delete or share a "
        "Gate Vault record, call this with tool='delete_vault_record' "
        "or 'share_vault_record' and args {vault_id, record_id} — an "
        "existing record in that vault always returns HOLD, and the "
        "approved resume executes the delete/share for real."
    ),
    annotations=ToolAnnotations(
        title="Evaluate a tool call before executing it",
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
    call = ToolCall(tool=tool, args=args or {}, env=env,
                    context=context or {})
    if tool in VAULT_GATED_TOOLS:
        # Server-layer verdict (see _vault_decision); the core gate's
        # frozen rule set is not consulted for vault tools, so frozen
        # parity is unaffected.
        decision = _vault_decision(call)
    else:
        decision = _gate.decide(call)
    append_audit(AUDIT_PATH, audit_record(decision, call))
    out = decision.to_dict()
    out["hold_id"] = None
    out["hold_status"] = None
    if decision.decision == "HOLD":
        with _lock:
            hold = _holds.create(call, decision)
        out["hold_id"] = hold.hold_id
        out["hold_status"] = hold.status
    return out


@mcp.tool(
    title="Approve or decline a held tool call",
    description=(
        "Record a human decision on a tool call that evaluate_tool_call "
        "put on HOLD. Use this when a human has reviewed the held call "
        "(identified by hold_id) and decided: decision='approve' marks "
        "it APPROVED so it can be resumed once; decision='decline' "
        "marks it DECLINED so it can never execute. This tool executes "
        "nothing — approval and execution are separate steps. The "
        "decision is recorded in the server's audit log. Declining is "
        "final — it permanently cancels the held call — which is why "
        "this tool is annotated destructive even though it executes "
        "nothing. Repeating the same decision on an already-decided "
        "hold returns an error and changes nothing."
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
        "The human's decision on the held call: 'approve' marks it "
        "APPROVED so it can be resumed exactly once; 'decline' marks "
        "it DECLINED so it can never execute."))],
    approver: Annotated[str, Field(description=(
        "Optional name or identifier of the human making the "
        "decision, recorded in the audit log. Defaults to empty "
        "(unspecified)."))] = "",
) -> dict:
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
        "Resume a held tool call after a human approved it with "
        "approve_or_decline_hold. Executes the held call exactly once "
        "— and only if its stored state is APPROVED. A second resume, "
        "or resuming a declined, already-executed, or still-held call, "
        "returns an error and executes nothing (at-most-once is a "
        "property of the persisted state, so it survives restarts). "
        "Vault holds (delete_vault_record / share_vault_record) "
        "execute FOR REAL against the caller's Gate Vault. Other, "
        "external calls (refunds, emails, deletes on systems this "
        "server is not connected to) run as a dry run only — this "
        "server cannot itself perform them. Execution is confined "
        "to this server: vault actions run against the server's own "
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
    try:
        with _lock:
            result = _holds.resume(hold_id, _executor)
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
# Gate Vault tools — real records, owned by the caller, keyed by vault_id
# ---------------------------------------------------------------------------
@mcp.tool(
    title="Create a record in your Gate Vault",
    description=(
        "Create a real record in the caller's own Gate Vault. The "
        "record is stored server-side (persistent SQLite store, "
        "survives restarts), isolated under the supplied vault_id, "
        "and the returned record id identifies it for "
        "get_vault_record and for gated delete/share via "
        "evaluate_tool_call. Treat vault_id like a password: anyone "
        "with it can read this vault's records."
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
        "The caller's vault identifier — an unguessable string that "
        "keys and isolates this user's records. The same vault_id "
        "must be supplied to list, get, delete, or share them."))],
    title: Annotated[str, Field(description=(
        "A short title for the record, e.g. 'API rollback note'."))],
    content: Annotated[str, Field(description=(
        "The record's full content — the note, text, or data the "
        "user wants stored in their vault."))] = "",
) -> dict:
    try:
        with _lock:
            record = _vault.create_record(vault_id, title, content)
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
        "List the caller's own Gate Vault records — id, title, and "
        "creation time for each, oldest first. Only records stored "
        "under the supplied vault_id are shown; other vaults' records "
        "are never visible. Use get_vault_record for a record's full "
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
        "The caller's vault identifier — the same string used when "
        "the records were created. Only that vault's records list."))],
) -> dict:
    try:
        records = _vault.list_records(vault_id)
    except VaultError as exc:
        return {"error": str(exc)}
    return {"vault_id": vault_id, "count": len(records),
            "records": records}


@mcp.tool(
    title="Get one record from your Gate Vault",
    description=(
        "Fetch one Gate Vault record's full content by its record "
        "id. The record is returned only if it belongs to the "
        "supplied vault_id; a record from another vault returns the "
        "same 'not found' error as a missing record."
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
        "The caller's vault identifier — the record is returned only "
        "if it was stored under this exact vault_id."))],
    record_id: Annotated[str, Field(description=(
        "The record id returned by create_vault_record (or shown by "
        "list_vault_records)."))],
) -> dict:
    try:
        record = _vault.get_record(vault_id, record_id)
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

## Gate Vault gated actions (server layer, v0.3)

Two further tool names are recognised by `evaluate_tool_call` in the
server layer (they are not part of the frozen R1–R10 known-tool set):
`delete_vault_record` and `share_vault_record`, with args
`{{vault_id, record_id}}`. An existing record in the caller's own
vault always HOLDs (`VAULT_IRREVERSIBLE_HOLD` /
`VAULT_SHARE_HOLD`) — never allowlisted — and an approved resume
executes it for real against the Vault, exactly once. A record that
is missing or belongs to another vault BLOCKs
(`VAULT_RECORD_NOT_FOUND`); nothing is held.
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
    mcp.run(transport="streamable-http")
