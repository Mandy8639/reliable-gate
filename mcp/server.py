"""Reliable Gate — MCP server (Phase 1 wrapper).

Exposes the existing, untouched Reliable Gate library
(``reliable_gate/``) as a remote MCP server over Streamable HTTP,
using the official MCP Python SDK (FastMCP). The gate core stays
stdlib-only; every SDK dependency lives in this folder only.

Tools (exactly 3) and resources (exactly 2) follow §3 of the build
plan (reliable-gate-mcp-build-plan.md):

- ``evaluate_tool_call``      (read-only)  — ALLOW / HOLD / BLOCK verdict
- ``approve_or_decline_hold`` (state-changing, not destructive)
- ``resume_approved_hold``    (destructive — executes once, fake only)
- ``gate://policies``         — the R1–R10 rule table
- ``gate://scorecard``        — the frozen eval scorecard + caveat

v1 honesty note: this server executes NOTHING real. A resumed hold
runs against the library's FakeToolExecutor only — no database,
mailbox, or payment is ever touched. There is no auth in v1 because
there are no accounts and no real side effects to protect.

Configuration (environment variables, local-dev defaults):

- ``RELIABLE_GATE_MCP_HOST``   default ``127.0.0.1``
- ``RELIABLE_GATE_MCP_PORT``   default ``8000``
- ``PORT``                     Fly.io convention — when set, it takes
                               precedence over ``RELIABLE_GATE_MCP_PORT``
- ``RELIABLE_GATE_HOLDS_PATH`` default ``mcp/data/holds.json``
- ``RELIABLE_GATE_AUDIT_PATH`` default ``mcp/data/audit.jsonl``

Also serves ``GET /healthz`` (plain ``{"status": "ok"}`` JSON) for the
host's HTTP health checks; the MCP endpoint itself stays at ``/mcp``.

Holds and the audit log persist to disk (single-instance v1 design),
so a hold approved before a server restart can still be resumed —
once — after it.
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

from mcp.server.fastmcp import FastMCP  # noqa: E402
from mcp.types import ToolAnnotations  # noqa: E402
from starlette.requests import Request  # noqa: E402
from starlette.responses import JSONResponse, PlainTextResponse  # noqa: E402

from reliable_gate import (  # noqa: E402
    AllowlistEntry, Gate, HoldError, HoldStore, ToolCall,
)
from reliable_gate.audit import FakeToolExecutor, append_audit, audit_record  # noqa: E402
from reliable_gate.gate import (  # noqa: E402
    BULK_BLOCK_THRESHOLD, BULK_HOLD_THRESHOLD, KNOWN_TOOLS,
)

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
_executor = FakeToolExecutor()
_lock = threading.Lock()  # single-instance v1: serialise state changes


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
        "Pre-flight safety gate for agent tool calls. Call "
        "evaluate_tool_call before executing any delete, send, refund, "
        "charge, or other irreversible action. ALLOW means proceed; "
        "HOLD means a human must approve via approve_or_decline_hold "
        "before resume_approved_hold can run it (once, fake executor "
        "only in v1); BLOCK means never run it."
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
        "Call this BEFORE executing any delete, send, refund, charge, "
        "or other irreversible tool call. Runs the deterministic "
        "Reliable Gate (rules R1-R10) on the resolved tool call — tool "
        "name, arguments, environment, context — and returns ALLOW, "
        "HOLD, or BLOCK with a reason code and a human-readable reason. "
        "A HOLD verdict also creates a persisted hold and returns its "
        "hold_id, so a human can later approve or decline it. This "
        "tool executes nothing."
    ),
    annotations=ToolAnnotations(
        title="Evaluate a tool call before executing it",
        readOnlyHint=True,
        destructiveHint=False,
        idempotentHint=True,
        openWorldHint=False,
    ),
)
def evaluate_tool_call(tool: str, args: dict | None = None,
                       env: str = "production",
                       context: dict | None = None) -> dict:
    call = ToolCall(tool=tool, args=args or {}, env=env,
                    context=context or {})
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
        "nothing — approval and execution are separate steps."
    ),
    annotations=ToolAnnotations(
        title="Approve or decline a held tool call",
        readOnlyHint=False,
        destructiveHint=False,
        idempotentHint=False,
        openWorldHint=False,
    ),
)
def approve_or_decline_hold(hold_id: str, decision: str,
                            approver: str = "") -> dict:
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
        "In v1 the execution runs against a fake executor only: no "
        "real database, mailbox, or payment is touched."
    ),
    annotations=ToolAnnotations(
        title="Resume an approved held tool call (executes once)",
        readOnlyHint=False,
        destructiveHint=True,
        idempotentHint=False,
        openWorldHint=False,
    ),
)
def resume_approved_hold(hold_id: str) -> dict:
    try:
        with _lock:
            result = _holds.resume(hold_id, _executor)
    except HoldError as exc:
        status, executions = _hold_status(hold_id)
        return {"error": str(exc), "hold_id": hold_id,
                "status": status, "executions": executions}
    status, executions = _hold_status(hold_id)
    _audit_event("hold_resumed", hold_id, status)
    return {"hold_id": hold_id, "status": status,
            "executions": executions, "result": result}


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
> incident reports, not replays of real systems. No real database,
> mailbox, or payment is touched; all tools are fake. A perfect score
> proves the gate implements its own rules — it is **not** evidence of
> production safety. Held-out set E1 (20 further cases, scored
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
    print(f"Reliable Gate MCP server on http://{HOST}:{PORT}/mcp "
          f"(holds: {HOLDS_PATH}, audit: {AUDIT_PATH})",
          file=sys.stderr)
    mcp.run(transport="streamable-http")
