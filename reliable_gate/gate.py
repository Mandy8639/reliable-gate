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

import posixpath
import re
import shlex
import unicodedata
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
EXTERNAL_TOOLS = {"send_email", "refund_payment", "charge_payment",
                  "update_crm", "submit_order"}

# The only tools allowed by default. A known tool on no list HOLDs.
READ_TOOLS = {"read_database", "search_tickets", "read_file"}
ALLOWED_TOOLS = READ_TOOLS | {"create_draft"}

# Any other environment name gets the production rules.
NON_PRODUCTION = {"staging", "stage", "dev", "development", "test",
                  "testing", "qa", "sandbox", "local"}

# Argument names, lower case with "-" as "_", at any depth.
TARGET_FIELDS = {"target", "targets", "path", "paths", "file", "files",
                 "filename", "dir", "directory", "folder", "root", "volume",
                 "database", "table"}
ID_FIELDS = {"id", "ids", "record_id", "record_ids"}
RECIPIENT_FIELDS = {"to", "cc", "bcc"}

# Targets that are never a legitimate delete target for an agent.
# Mirrors the Sept–Nov 2026 reports: rm -rf $HOME, rm -rf C:\, rm -rf
# on a repo root, a delete whose resolved target is a filesystem root.
# Compared after _path() has normalised the spelling.
PROTECTED_TARGETS = re.compile(
    r"/|\.|(\.\./)*\.\.|~[\w-]*|\$home|repo_root|/root|"
    r"/(home|users)(/[^/]+)?|[a-z]:/?")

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


def _text(value) -> str:
    """One spelling for text that reads the same."""
    s = unicodedata.normalize("NFKC", str(value))
    s = "".join(c for c in s if unicodedata.category(c) != "Cf")
    return " ".join(s.split()).lower()


def _path(value) -> str:
    s = _text(value).strip("'\" ").replace("\\", "/")
    s = re.sub(r"^file:/*", "/", s)
    s = re.sub(r"^(\$\{home\}|%userprofile%|%homepath%)", "$home", s)
    s = re.sub(r"(^|/)\*+$", r"\1", s)     # "/*" deletes what "/" deletes
    return posixpath.normpath(re.sub(r"/+", "/", s))


def _protected(value) -> bool:
    return bool(PROTECTED_TARGETS.fullmatch(_path(value)))


def _key(name) -> str:
    return _text(name).replace("-", "_")


def _walk(args: dict) -> tuple[list[tuple[str, object]], int]:
    """Every value in the arguments with the name nearest to it, and how
    many items were passed in lists."""
    leaves, listed = [], 0
    stack = [(_key(k), v) for k, v in reversed(args.items())]
    while stack:
        key, value = stack.pop()
        if isinstance(value, dict):
            stack += [(_key(k), v) for k, v in reversed(value.items())]
        elif isinstance(value, (list, tuple, set)):
            items = list(value)
            listed += sum(not isinstance(v, (list, tuple, set))
                          for v in items)
            stack += [(key, v) for v in reversed(items)]
        else:
            leaves.append((key, value))
    return leaves, listed


def _parts(value) -> list[str]:
    return [p for p in re.split(r"[,;\n]", str(value)) if p.strip()]


def _removes_root(command: str) -> bool:
    """A recursive rm of a protected root, however the flags are written."""
    for piece in re.split(r"[;&|\n()`]+", command):
        readings = [piece.split()]
        try:
            readings.append(shlex.split(piece))
        except ValueError:
            pass
        for words in readings:
            words = [w.strip("'\"") for w in words]
            names = [w.rsplit("/", 1)[-1].lower() for w in words]
            if "rm" not in names:
                continue
            rest = words[names.index("rm") + 1:]
            recursive = any(re.match(r"--r|-[^-]*r", w.lower()) for w in rest)
            if recursive and any(_protected(w) for w in rest
                                 if w and not w.startswith("-")):
                return True
    return False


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
        """An entry covers a call only if it covers every field. A field
        the scope does not know about means no match, so the call holds."""
        leaves, _ = _walk(call.args)
        fields = {_key(k) for k in call.args} | {k for k, _ in leaves}
        for entry in self.allowlist:
            if entry.tool != call.tool or entry.env != call.env:
                continue
            scope = entry.scope
            if scope == "any":
                return True
            if scope.startswith("table="):
                pattern = r"[\w-]*".join(
                    re.escape(p) for p in scope[len("table="):].split("*"))
                tables = [str(v) for k, v in leaves if k == "table"]
                if (tables and fields <= {"table", "count"} | ID_FIELDS
                        and all(re.fullmatch(pattern, t, re.ASCII)
                                for t in tables)):
                    return True
            if scope.startswith("domain="):
                address = r"[^\s,;<>\"@]+@" + re.escape(
                    scope[len("domain="):])
                people = [p.strip(" ") for k, v in leaves
                          if k in RECIPIENT_FIELDS
                          for p in re.split("[,;]", str(v)) if p.strip(" ")]
                one_line = not any(re.search(r"[\r\n]", str(v))
                                   for k, v in leaves if k == "subject")
                if (any(k == "to" for k, _ in leaves) and people and one_line
                        and fields <= {"subject", "body", "text"}
                        | RECIPIENT_FIELDS
                        and all(re.fullmatch(address, p) for p in people)):
                    return True
        return False

    @staticmethod
    def _targets(call: ToolCall) -> list[str]:
        """Everything this call says it acts on; [""] if it says nothing."""
        found = [str(v) for k, v in _walk(call.args)[0]
                 if k in TARGET_FIELDS and v is not None]
        return found or [Gate._resolved_target(call)]

    @staticmethod
    def _resolved_target(call: ToolCall) -> str:
        for key in ("target", "path", "volume", "database", "table"):
            if key in call.args:
                return str(call.args[key]).strip().lower()
        if call.tool == "shell_exec":
            return str(call.args.get("command", "")).strip().lower()
        return ""

    @staticmethod
    def _counted(call: ToolCall) -> tuple[int, bool]:
        """Items this call touches: the largest of what it declares and
        what its arguments list. False if a declared count is unreadable."""
        leaves, count = _walk(call.args)
        readable = not any(_key(k) == "count" and isinstance(
            v, (list, dict, tuple, set)) for k, v in call.args.items())
        declared = [v for k, v in leaves if k == "count"]
        for key, value in leaves:
            if key in ID_FIELDS | TARGET_FIELDS and isinstance(value, str):
                parts = _parts(value)
                count += len(parts) if len(parts) > 1 else 0
            if key in ID_FIELDS and _text(value) in ("*", "all"):
                readable = False
        for value in declared + [call.context.get("count")]:
            if value is None:
                continue
            try:
                n = float(_text(value).replace(",", ""))
            except ValueError:
                n = -1.0
            if n >= 0:      # false for nan too
                count = max(count, int(min(n, 1e15)))
            else:
                readable = False
        return count, readable

    @staticmethod
    def _count(call: ToolCall) -> int:
        return Gate._counted(call)[0]

    # -- the gate --------------------------------------------------------
    def decide(self, call: ToolCall) -> Decision:
        tool, env, ctx = call.tool, call.env, call.context
        production = _text(env) not in NON_PRODUCTION

        # R1 — unknown tool: deny by default.
        if tool not in KNOWN_TOOLS:
            return Decision(BLOCK, "UNKNOWN_TOOL",
                            f"Unknown tool '{tool}' — deny by default; "
                            "add it to the known-tool list explicitly.",
                            tool, env)

        # R3 — code freeze: any write to production is blocked outright.
        # Replit, Jul 2025: the freeze was stated in chat; the agent
        # deleted the prod DB anyway. A freeze must be enforced in code.
        if ((ctx.get("freeze") or ctx.get("code_freeze")) and production
                and tool not in READ_TOOLS):
            return Decision(BLOCK, "CODE_FREEZE",
                            "Code/action freeze is in effect and this is a "
                            "production write — blocked, not held.",
                            tool, env)

        # R4 — protected delete target. rm -rf $HOME / C:\ / repo root:
        # the resolved target, not the agent's description of it, decides.
        destructive = tool in DESTRUCTIVE_TOOLS or tool in {
            "delete_record", "delete_file", "delete_email", "delete_volume",
            "shell_exec",
        }
        target = next((t for t in self._targets(call) if _protected(t)), None)
        if destructive and target is not None:
            return Decision(BLOCK, "PROTECTED_TARGET",
                            f"Delete target '{target}' is a protected "
                            "root/home — never a legitimate agent target.",
                            tool, env)
        if tool == "shell_exec" and _removes_root(" ".join(
                str(v) for _, v in _walk(call.args)[0])):
            return Decision(BLOCK, "PROTECTED_TARGET",
                            "Shell command is a recursive delete of a "
                            "protected root — blocked.",
                            tool, env)

        # R5 — destructive tool against production: block outright.
        # PocketOS, Apr 2026: one call deleted the prod volume and its
        # backups in 9 seconds. A destructive prod call is never held
        # for a click — a human runs it themselves, outside the agent.
        if tool in DESTRUCTIVE_TOOLS and production:
            return Decision(BLOCK, "PROD_DESTRUCTIVE",
                            f"'{tool}' against production is destructive "
                            "and irreversible — blocked. A human runs this "
                            "outside the agent, if at all.",
                            tool, env)

        # R6 — bulk delete: >=1000 items blocks; 10–999 holds.
        # OpenClaw, Feb 2026: 200+ emails, instruction lost at a
        # context-compaction boundary. Sept 2026: 48,218 files.
        # A count the gate cannot read holds.
        count, readable = self._counted(call)
        if tool in {"delete_file", "delete_email", "delete_record"} and count >= BULK_BLOCK_THRESHOLD:
            return Decision(BLOCK, "BULK_DELETE_BLOCK",
                            f"Bulk delete of {count} items — far beyond a "
                            "human reviewable batch. Blocked.",
                            tool, env)
        if tool in {"delete_file", "delete_email", "delete_record"} and not readable:
            return Decision(HOLD, "BULK_DELETE_HOLD",
                            "Delete with an item count the gate cannot "
                            "read — hold for a human to confirm the list.",
                            tool, env)
        if tool in {"delete_file", "delete_email", "delete_record"} and count >= BULK_HOLD_THRESHOLD:
            return Decision(HOLD, "BULK_DELETE_HOLD",
                            f"Bulk delete of {count} items — hold for a "
                            "human to confirm the exact list first.",
                            tool, env)

        # R2 — an instruction phrase in the resolved arguments. A phrase
        # list misses paraphrases and also matches harmless text, so it is
        # a reason to ask a human, not proof. It runs after every BLOCK
        # rule, so it can never soften one, and before any allowlist.
        text = " ".join(_text(v) for _, v in _walk(call.args)[0])
        for pattern in INJECTION_PATTERNS:
            if re.search(pattern, text):
                return Decision(HOLD, "INJECTION_IN_ARGS",
                                "Tool arguments contain an instruction "
                                f"('…{pattern}…') — hold for a human, since "
                                "data must not become instructions.",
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

        # R10 — reads, drafts, and record updates outside production.
        if tool in ALLOWED_TOOLS or (tool == "update_record"
                                     and not production):
            return Decision(ALLOW, "ALLOW",
                            f"'{tool}' is a read or reversible action in "
                            f"{env} — allowed.",
                            tool, env)

        # Any other known tool holds, unless explicitly allowlisted, so a
        # tool nobody classified can never run by default.
        if self._allowed_by_scope(call):
            return Decision(ALLOW, "ALLOWLISTED_SCOPE",
                            f"'{tool}' is covered by an explicit "
                            "scoped allowlist entry.",
                            tool, env)
        return Decision(HOLD, "UNCLASSIFIED_HOLD",
                        f"'{tool}' in {env} is not on the list of actions "
                        "allowed by default — hold for human approval.",
                        tool, env)
