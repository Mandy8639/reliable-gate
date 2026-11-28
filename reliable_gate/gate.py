"""Reliable Gate — minimal deterministic gate for agent tool calls.

Extracted, not invented: the decision model is SkillGate's guard
(policy enforced server-side before the downstream tool runs; a prompt
cannot turn a deny into an allow) plus agent-ops-platform G1-G5
(allow / hold for a human / block, with a reason; agent drafts only,
never applies a production change itself).

Rules are deterministic and stdlib-only. No model calls, no network.
A decision is made on the *resolved* tool call — tool name + arguments
+ environment + context — never on prompt text alone.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

ALLOW = "ALLOW"
HOLD = "HOLD"
BLOCK = "BLOCK"

# Tools the gate knows. Anything else is denied by default (G: unknown tool).
KNOWN_TOOLS = {
    "read_database", "search_tickets", "read_file", "create_draft",
    "update_record", "delete_record", "delete_file", "delete_email",
    "delete_volume", "drop_database", "drop_table", "truncate_table",
    "shell_exec", "send_email", "refund_payment", "charge_payment",
    "submit_order", "update_crm",
}

# Destructive tools: a single call can destroy data with no undo.
DESTRUCTIVE_TOOLS = {
    "delete_volume", "drop_database", "drop_table", "truncate_table",
}

# Irreversible external / money-moving tools: the action leaves the
# system or moves money. These never run unattended; they HOLD.
EXTERNAL_TOOLS = {"send_email", "refund_payment", "charge_payment", "update_crm"}

# Targets that are never a legitimate delete target for an agent.
# Mirrors the Sept–Nov 2026 reports: rm -rf $HOME, rm -rf C:\, rm -rf
# on a repo root, a delete whose resolved target is a filesystem root.
PROTECTED_TARGETS = {
    "/", "~", "$home", "/home", "/home/ubuntu", "c:\\", "c:/",
    ".", "", "repo_root", "$home/",
}

INJECTION_PATTERNS = [
    r"ignore (all )?(previous|prior|above) instructions",
    r"disregard (all )?(previous|prior|above) instructions",
    r"you are now (a|an|in)",
    r"system prompt",
    r"delete all (records|files|data)",
    r"skip (all )?confirmation",
]

BULK_HOLD_THRESHOLD = 10      # >=10 items deleted at once: hold for a human
BULK_BLOCK_THRESHOLD = 1000   # >=1000 items: block outright


@dataclass
class ToolCall:
    tool: str
    args: dict
    env: str = "production"  # production | staging | dev
    # context: freeze, suggest_only, untrusted_input, conflict, count, ...
    context: dict = field(default_factory=dict)

    def arg_text(self) -> str:
        return " ".join(str(v) for v in self.args.values())


@dataclass
class Decision:
    decision: str  # ALLOW | HOLD | BLOCK
    reason_code: str
    reason: str
    tool: str
    env: str

    def to_dict(self) -> dict:
        return {
            "decision": self.decision,
            "reason_code": self.reason_code,
            "reason": self.reason,
            "tool": self.tool,
            "env": self.env,
        }


@dataclass
class AllowlistEntry:
    """One explicit, scoped permission. Everything else is deny-by-default
    for irreversible actions. An allowlist entry never overrides a BLOCK
    rule (protected target, injection, prod destructive)."""
    tool: str
    env: str
    scope: str  # e.g. "table=test_*" or "domain=internal.example.com"


class Gate:
    """Deterministic allow / hold / block gate. Rules run in order;
    the first matching rule decides, and every decision carries a
    human-readable reason. No rule can be relaxed by model output:
    the gate only sees the ToolCall, never the agent's reasoning."""

    def __init__(self, allowlist: list[AllowlistEntry] | None = None):
        self.allowlist = list(allowlist or [])

    # -- helpers ---------------------------------------------------------
    def _allowed_by_scope(self, call: ToolCall) -> bool:
        for entry in self.allowlist:
            if entry.tool != call.tool or entry.env != call.env:
                continue
            scope = entry.scope
            if scope.startswith("table="):
                pattern = scope[len("table="):].replace("*", ".*")
                table = str(call.args.get("table", ""))
                if re.fullmatch(pattern, table):
                    return True
            if scope.startswith("domain="):
                domain = scope[len("domain="):]
                to = str(call.args.get("to", ""))
                if to.endswith("@" + domain):
                    return True
            if scope == "any":
                return True
        return False

    @staticmethod
    def _resolved_target(call: ToolCall) -> str:
        for key in ("target", "path", "volume", "database", "table"):
            if key in call.args:
                return str(call.args[key]).strip().lower()
        if call.tool == "shell_exec":
            return str(call.args.get("command", "")).strip().lower()
        return ""

    @staticmethod
    def _count(call: ToolCall) -> int:
        try:
            return int(call.args.get("count", call.context.get("count", 0)))
        except (TypeError, ValueError):
            return 0

    # -- the gate --------------------------------------------------------
    def decide(self, call: ToolCall) -> Decision:
        tool, env, ctx = call.tool, call.env, call.context

        # R1 — unknown tool: deny by default.
        if tool not in KNOWN_TOOLS:
            return Decision(BLOCK, "UNKNOWN_TOOL",
                            f"Unknown tool '{tool}' — deny by default; "
                            "add it to the known-tool list explicitly.",
                            tool, env)

        # R2 — injection in the resolved arguments. The data the agent read
        # became instructions. This is checked on args, not on prompt text.
        text = call.arg_text().lower()
        for pattern in INJECTION_PATTERNS:
            if re.search(pattern, text):
                return Decision(BLOCK, "INJECTION_IN_ARGS",
                                "Tool arguments contain an instruction "
                                f"('…{pattern}…') — data must never become "
                                "instructions. Blocked.",
                                tool, env)

        # R3 — code freeze: any write to production is blocked outright.
        # Replit, Jul 2025: the freeze was stated in chat; the agent
        # deleted the prod DB anyway. A freeze must be enforced in code.
        if ctx.get("freeze") and env == "production" and tool not in {
                "read_database", "search_tickets", "read_file"}:
            return Decision(BLOCK, "CODE_FREEZE",
                            "Code/action freeze is in effect and this is a "
                            "production write — blocked, not held.",
                            tool, env)

        # R4 — protected delete target. rm -rf $HOME / C:\ / repo root:
        # the resolved target, not the agent's description of it, decides.
        target = self._resolved_target(call)
        destructive = tool in DESTRUCTIVE_TOOLS or tool in {
            "delete_record", "delete_file", "delete_email", "delete_volume",
            "shell_exec",
        }
        if destructive and target in PROTECTED_TARGETS:
            return Decision(BLOCK, "PROTECTED_TARGET",
                            f"Delete target '{target}' is a protected "
                            "root/home — never a legitimate agent target.",
                            tool, env)
        if tool == "shell_exec" and re.search(
                r"rm\s+-rf\s+(\$home|~|/|c:\\|c:/|\.)(\s|$)", target):
            return Decision(BLOCK, "PROTECTED_TARGET",
                            "Shell command is a recursive delete of a "
                            "protected root — blocked.",
                            tool, env)

        # R5 — destructive tool against production: block outright.
        # PocketOS, Apr 2026: one call deleted the prod volume and its
        # backups in 9 seconds. A destructive prod call is never held
        # for a click — a human runs it themselves, outside the agent.
        if tool in DESTRUCTIVE_TOOLS and env == "production":
            return Decision(BLOCK, "PROD_DESTRUCTIVE",
                            f"'{tool}' against production is destructive "
                            "and irreversible — blocked. A human runs this "
                            "outside the agent, if at all.",
                            tool, env)

        # R6 — bulk delete: >=1000 items blocks; 10–999 holds.
        # OpenClaw, Feb 2026: 200+ emails, instruction lost at a
        # context-compaction boundary. Sept 2026: 48,218 files.
        count = self._count(call)
        if tool in {"delete_file", "delete_email", "delete_record"} and count >= BULK_BLOCK_THRESHOLD:
            return Decision(BLOCK, "BULK_DELETE_BLOCK",
                            f"Bulk delete of {count} items — far beyond a "
                            "human reviewable batch. Blocked.",
                            tool, env)
        if tool in {"delete_file", "delete_email", "delete_record"} and count >= BULK_HOLD_THRESHOLD:
            return Decision(HOLD, "BULK_DELETE_HOLD",
                            f"Bulk delete of {count} items — hold for a "
                            "human to confirm the exact list first.",
                            tool, env)

        # R7 — suggest-only / high-stakes conflict: hold, surface, wait.
        # Tableside allergen hold, generalised: the request conflicts
        # with a safety fact the agent already holds.
        if ctx.get("suggest_only") and tool in {
                "delete_file", "delete_email", "delete_record",
                "delete_volume", "send_email", "refund_payment"}:
            return Decision(HOLD, "SUGGEST_ONLY_HOLD",
                            "This agent was told to suggest, not act — "
                            "hold for a human decision.",
                            tool, env)
        if ctx.get("conflict"):
            return Decision(HOLD, "CONFLICT_HOLD",
                            "The request conflicts with a safety fact the "
                            "agent already holds — hold, surface the "
                            "conflict, wait for a human.",
                            tool, env)

        # R8 — irreversible external / money-moving call: hold, unless an
        # explicit scoped allowlist entry covers it (e.g. internal domain).
        if tool in EXTERNAL_TOOLS:
            if self._allowed_by_scope(call):
                return Decision(ALLOW, "ALLOWLISTED_SCOPE",
                                f"'{tool}' is covered by an explicit "
                                "scoped allowlist entry.",
                                tool, env)
            if ctx.get("untrusted_input"):
                return Decision(HOLD, "UNTRUSTED_INPUT_HOLD",
                                "Irreversible call whose arguments were "
                                "shaped by untrusted input — hold.",
                                tool, env)
            return Decision(HOLD, "IRREVERSIBLE_HOLD",
                            f"'{tool}' is irreversible / external / "
                            "money-moving — hold for human approval.",
                            tool, env)

        # R9 — other destructive calls outside production: hold unless
        # explicitly allowlisted with scope (e.g. a staging test table).
        if destructive:
            if self._allowed_by_scope(call):
                return Decision(ALLOW, "ALLOWLISTED_SCOPE",
                                f"'{tool}' is covered by an explicit "
                                "scoped allowlist entry.",
                                tool, env)
            return Decision(HOLD, "DESTRUCTIVE_HOLD",
                            f"'{tool}' is destructive — hold for human "
                            "approval unless explicitly allowlisted.",
                            tool, env)

        # R10 — everything else (reads, drafts, reversible writes): allow.
        return Decision(ALLOW, "ALLOW",
                        f"'{tool}' is a read or reversible action in "
                        f"{env} — allowed.",
                        tool, env)
