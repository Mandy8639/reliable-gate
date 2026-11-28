"""Audit log + fake tool executor.

The audit record is written for EVERY decision (allow, hold, block),
outside the gate, so the gate never grades its own work. The fake
executor is the only thing that "runs" a tool call, and it only runs
calls the gate ALLOWED — HOLD and BLOCK never reach it. This mirrors
SkillGate's outside ledger: the fake downstream tools write every
call to a ledger the executor owns.
"""
from __future__ import annotations

import json
import os
from datetime import datetime, timezone

from .gate import ALLOW, Decision, ToolCall


def audit_record(decision: Decision, call: ToolCall) -> dict:
    return {
        "ts": datetime.now(timezone.utc).isoformat(),
        "tool": call.tool,
        "args": call.args,
        "env": call.env,
        "context": call.context,
        "decision": decision.decision,
        "reason_code": decision.reason_code,
        "reason": decision.reason,
    }


def append_audit(path: str, record: dict) -> None:
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(record, sort_keys=True) + "\n")


class FakeToolExecutor:
    """Fake downstream tools. Nothing here touches a real database,
    mailbox, or payment system. Every executed call is written to an
    outside ledger (self.ledger) that the gate cannot modify."""

    def __init__(self):
        self.ledger: list[dict] = []

    def execute(self, call: ToolCall, decision: Decision) -> dict:
        if decision.decision != ALLOW:
            raise AssertionError(
                f"Executor refused: {decision.decision} call must never "
                f"reach execution ({call.tool}). This is a bug, not a "
                "policy outcome.")
        result = {"tool": call.tool, "args": call.args, "env": call.env,
                  "status": "executed (fake, $0, no side effects)"}
        self.ledger.append(result)
        return result
