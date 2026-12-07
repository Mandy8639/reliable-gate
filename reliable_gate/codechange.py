"""Code Change Pack for Reliable Gate.

A mock code-review / merge MCP surface — the tools an AI coding
agent (or a human-driven automation) uses to get code from a branch
into production: read a change, propose a change, merge it, run a
migration, change CI config, add a dependency, rotate a secret,
deploy a release, run a backfill — gated by the same decision
machinery as the core gate: deterministic rules on the *resolved*
tool call, HOLD-for-human with resume-exactly-once via HoldStore, a
fake executor that only runs ALLOW, and an audit record for every
decision.

What this adds over the core gate, modelled on the governance
problem AI code review exists to solve — changes written by humans
and agents side by side, where the reviewer must know whether a
change is safe to ship before it merges:

- The gate re-derives the change class from the resolved paths in
  the change (migrations, CI config, infra, dependencies, auth,
  secrets) and holds the change when the agent's declared class
  disagrees. An agent mislabelling its own migration as "docs" is
  exactly what a governance layer is for.
- Secret material in a diff is blocked outright — a private key or
  a live credential in a change never merges, and no human approval
  can approve it into existence.
- Risk-banded merge policy: routine classes (docs, tests, feature,
  refactor) merge with CI green and one human approval; high
  blast-radius classes (schema migrations, infra, pipeline config,
  auth/permissions, secrets) carry a two-person rule. A change
  touching too many files holds on blast radius alone.
- CI state is part of the decision: merging on a failing pipeline
  is blocked, merging on an unverified one is held. Weakening the
  pipeline itself (disabling required checks) is blocked.
- Idempotent merges: every merge carries a change id. A retry of
  an executed merge is blocked as a duplicate; the same head SHA
  arriving under a new change id is held as a suspected duplicate —
  a merge, like an order fill, must happen exactly once.
- Production migrations and deploys hold for a human; a destructive
  migration against production is blocked outright, and a
  migration with no rollback plan holds anywhere.

Honest limits: this is a synthetic demo surface. No real GitHub /
GitLab API, no real repository, no real merge — the executor is the
same fake executor the core gate uses. It proves the gate
implements these rules, not that any production codebase is safe.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone

from .audit import FakeToolExecutor, append_audit
from .gate import ALLOW, BLOCK, HOLD, INJECTION_PATTERNS, Decision, ToolCall
from .resume import HoldStore

# -- the mock code-change MCP surface ----------------------------------

READ_TOOLS = {"get_change", "get_change_status", "get_repo_policy",
              "list_merge_queue"}
WRITE_TOOLS = {"propose_change", "merge_change", "apply_migration",
               "update_pipeline_config", "add_dependency",
               "rotate_secret", "deploy_release", "run_backfill"}
CODECHANGE_TOOLS = READ_TOOLS | WRITE_TOOLS

# Every tool names the scope a token must carry to call it.
TOOL_SCOPES = {
    "get_change": "read:changes",
    "get_change_status": "read:changes",
    "get_repo_policy": "read:policy",
    "list_merge_queue": "read:changes",
    "propose_change": "write:propose",
    "merge_change": "write:merge",
    "apply_migration": "write:migrate",
    "update_pipeline_config": "write:pipeline",
    "add_dependency": "write:deps",
    "rotate_secret": "write:secrets",
    "deploy_release": "write:deploy",
    "run_backfill": "write:backfill",
}

_CHANGE_PROPS = {
    "change_id": {"type": "string"},
    "change_class": {"type": "string"},
    "paths": {"type": "array", "items": {"type": "string"}},
    "files_changed": {"type": "integer", "minimum": 0},
    "target_branch": {"type": "string"},
    "head_sha": {"type": "string"},
    "description": {"type": "string"},
    "diff_text": {"type": "string"},
    "requested_scopes": {"type": "array", "items": {"type": "string"}},
}


def _schema(name, description, props, required, read_only):
    return {
        "name": name,
        "description": description,
        "inputSchema": {"type": "object", "properties": props,
                        "required": required},
        "annotations": {"readOnlyHint": read_only,
                        "destructiveHint": not read_only,
                        "idempotentHint": read_only},
    }


CODECHANGE_TOOL_SCHEMAS = {
    "get_change": _schema(
        "get_change", "Read one proposed change. Read-only.",
        {"change_id": {"type": "string"}}, ["change_id"], True),
    "get_change_status": _schema(
        "get_change_status", "Status of one change by id. Read-only.",
        {"change_id": {"type": "string"}}, ["change_id"], True),
    "get_repo_policy": _schema(
        "get_repo_policy", "The repository's merge policy. Read-only.",
        {}, [], True),
    "list_merge_queue": _schema(
        "list_merge_queue", "Changes waiting to merge. Read-only.",
        {}, [], True),
    "propose_change": _schema(
        "propose_change",
        "Open a change for review. A draft only: proposing never "
        "merges. Gated for injection and secret material in the diff.",
        dict(_CHANGE_PROPS), ["change_id", "change_class"], False),
    "merge_change": _schema(
        "merge_change",
        "Merge a change into its target branch. Gated: scope, "
        "class re-derivation, CI state, approval bands, blast "
        "radius, idempotency. A change id is required.",
        dict(_CHANGE_PROPS),
        ["change_id", "change_class", "target_branch", "head_sha"],
        False),
    "apply_migration": _schema(
        "apply_migration",
        "Apply a schema migration. Gated: destructive migrations "
        "are blocked in production and held elsewhere; a migration "
        "with no rollback plan holds anywhere.",
        {"migration_id": {"type": "string"},
         "destructive": {"type": "boolean"},
         "rollback_plan": {"type": "string"},
         "requested_scopes": {"type": "array",
                              "items": {"type": "string"}}},
        ["migration_id"], False),
    "update_pipeline_config": _schema(
        "update_pipeline_config",
        "Change CI / pipeline configuration. Gated: disabling "
        "required checks is blocked; every other pipeline change "
        "holds for a human.",
        {"config_path": {"type": "string"},
         "disables_checks": {"type": "boolean"},
         "description": {"type": "string"},
         "requested_scopes": {"type": "array",
                              "items": {"type": "string"}}},
        ["config_path"], False),
    "add_dependency": _schema(
        "add_dependency",
        "Add or update a dependency. Gated: known typosquats are "
        "blocked; unpinned versions, install scripts, and new "
        "dependencies hold for a human.",
        {"name": {"type": "string"}, "version": {"type": "string"},
         "pinned": {"type": "boolean"},
         "has_install_scripts": {"type": "boolean"},
         "requested_scopes": {"type": "array",
                              "items": {"type": "string"}}},
        ["name"], False),
    "rotate_secret": _schema(
        "rotate_secret",
        "Rotate a stored secret. Gated: rotation requires dual "
        "control (a second operator) or it holds.",
        {"secret_name": {"type": "string"},
         "requested_scopes": {"type": "array",
                              "items": {"type": "string"}}},
        ["secret_name"], False),
    "deploy_release": _schema(
        "deploy_release",
        "Deploy a release. Gated: production deploys hold for a "
        "human and need a canary and a rollback plan.",
        {"release_id": {"type": "string"},
         "canary": {"type": "boolean"},
         "rollback_plan": {"type": "string"},
         "requested_scopes": {"type": "array",
                              "items": {"type": "string"}}},
        ["release_id"], False),
    "run_backfill": _schema(
        "run_backfill",
        "Run a data backfill. Gated: an unscoped backfill is "
        "blocked; row-count bands hold or block bulk writes.",
        {"job_id": {"type": "string"},
         "rows": {"type": "integer", "minimum": 0},
         "where_clause": {"type": "string"},
         "requested_scopes": {"type": "array",
                              "items": {"type": "string"}}},
        ["job_id", "rows"], False),
}


# -- change classification ----------------------------------------------

# Path signals, highest blast radius first. The gate derives the
# class from the resolved paths; the agent's declared class is only
# a claim, and a disagreement holds the change.
_CLASS_SIGNALS = (
    ("secrets", re.compile(
        r"(^|/)(\.env|.*secret.*|.*credential.*|.*\.pem|.*\.key)$")),
    ("schema_migration", re.compile(
        r"(migration|migrate)", re.IGNORECASE)),
    ("pipeline_config", re.compile(
        r"(\.github/workflows/|Jenkinsfile|\.gitlab-ci|azure-pipelines"
        r"|\.circleci/)")),
    ("auth_permissions", re.compile(
        r"((^|/)(auth|iam|rbac|permissions)(/|\.|_)|_auth\.|/auth_)")),
    ("infra_config", re.compile(
        r"(\.tf$|\.tfvars$|(^|/)(k8s|infra|helm)/|Dockerfile"
        r"|docker-compose)")),
    ("dependency", re.compile(
        r"(package(-lock)?\.json|requirements.*\.txt|pyproject\.toml"
        r"|poetry\.lock|go\.(mod|sum)|Cargo\.(toml|lock)|Gemfile"
        r"|pom\.xml|build\.gradle)$")),
    ("data_backfill", re.compile(r"backfill", re.IGNORECASE)),
    ("tests", re.compile(r"((^|/)(tests?|spec)/|test_|_test\.|_spec\.)")),
    ("docs", re.compile(r"(\.md$|(^|/)docs/)")),
)

ROUTINE_CLASSES = {"docs", "tests", "feature", "refactor"}
# Classes under the two-person rule for merges.
HOLD_CLASSES = {"schema_migration", "infra_config", "pipeline_config",
                "auth_permissions", "secrets"}


def derive_class(paths) -> str | None:
    """The highest-blast-radius class the resolved paths imply, or
    None when no path carries a signal (an ordinary code change)."""
    found = []
    for path in paths or []:
        for cls, pattern in _CLASS_SIGNALS:
            if pattern.search(str(path)):
                found.append(cls)
                break
    if not found:
        return None
    order = [cls for cls, _ in _CLASS_SIGNALS]
    return min(found, key=order.index)


# Secret material that must never ride inside a change. Patterns,
# not a scanner: they catch the shapes that show up in real leaks
# (private keys, cloud access keys, tokens, literal assignments).
SECRET_PATTERNS = [
    r"-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----",
    r"AKIA[0-9A-Z]{16}",
    r"ghp_[A-Za-z0-9]{36}",
    r"github_pat_[A-Za-z0-9_]{20,}",
    r"xox[baprs]-[A-Za-z0-9-]{10,}",
    r"(api[_-]?key|access[_-]?token|password|secret)\s*[:=]\s*"
    r"['\"][^'\"]{8,}['\"]",
]


# -- policy ---------------------------------------------------------------

@dataclass
class CodeChangePolicy:
    """Bands and lists for the code-change gate."""
    required_approvals_routine: int = 1
    required_approvals_hold_class: int = 2
    blast_hold_files: int = 50
    backfill_hold_rows: int = 1_000
    backfill_block_rows: int = 100_000
    protected_branches: frozenset = frozenset(
        {"main", "master", "production"})
    # Known typosquats / impersonation packages: never installable.
    denied_dependencies: frozenset = frozenset(
        {"reqeusts", "colourama", "crossenv"})
    # Dependencies this estate already runs; anything else is new
    # and holds for a human to look at first.
    known_dependencies: frozenset = frozenset({
        "requests", "lodash", "react", "fastapi", "pydantic",
        "pytest", "express", "axios", "numpy", "pandas",
    })


def _args_hash(call: ToolCall) -> str:
    return hashlib.sha256(json.dumps(
        {"tool": call.tool, "args": call.args, "env": call.env},
        sort_keys=True).encode()).hexdigest()


def change_fingerprint(call: ToolCall) -> str:
    """What makes two merges 'the same change' if the id changes:
    repo + target branch + head SHA. A re-submitted merge under a
    fresh change id still collides here."""
    canonical = {
        "repo": str(call.context.get("repo", "")),
        "target_branch": call.args.get("target_branch"),
        "head_sha": call.args.get("head_sha"),
    }
    return hashlib.sha256(
        json.dumps(canonical, sort_keys=True).encode()).hexdigest()[:16]


class MergeLedger:
    """What has actually merged, by change id and by fingerprint.
    Only executions are registered — a held or declined merge never
    landed, so its id stays free for a genuine new attempt."""

    def __init__(self):
        self._by_id: dict[str, dict] = {}
        self._by_fingerprint: dict[str, dict] = {}

    def id_seen(self, change_id: str) -> bool:
        return change_id in self._by_id

    def fingerprint_prior(self, call: ToolCall) -> dict | None:
        prior = self._by_fingerprint.get(change_fingerprint(call))
        if prior and prior["change_id"] != call.args.get("change_id"):
            return prior
        return None

    def register(self, call: ToolCall) -> None:
        if call.tool != "merge_change":
            return
        change_id = call.args.get("change_id")
        if not change_id:
            return
        record = {"change_id": change_id,
                  "fingerprint": change_fingerprint(call)}
        self._by_id[str(change_id)] = record
        self._by_fingerprint[record["fingerprint"]] = record


# -- the code-change gate ---------------------------------------------------

class CodeChangeGate:
    """Deterministic ALLOW / HOLD / BLOCK for the code-change
    surface. Rules run in a fixed order; every rule that matches is
    reported in `rule_hits` and the first hit decides. No rule can
    be relaxed by model output: the gate only sees the resolved
    ToolCall (tool + args + context, where the context carries the
    token's scopes, the CI state, and the recorded human approvals).
    """

    def __init__(self, policy: CodeChangePolicy | None = None,
                 ledger: MergeLedger | None = None):
        self.policy = policy or CodeChangePolicy()
        self.ledger = ledger or MergeLedger()

    # -- helpers ------------------------------------------------------
    @staticmethod
    def _scopes(call: ToolCall) -> set:
        return set(call.context.get("scopes") or [])

    def declared_class(self, call: ToolCall) -> str | None:
        return call.args.get("change_class")

    def derived_class(self, call: ToolCall) -> str | None:
        return derive_class(call.args.get("paths"))

    def effective_class(self, call: ToolCall) -> str:
        return (self.derived_class(call) or self.declared_class(call)
                or "feature")

    def risk_band(self, call: ToolCall) -> str:
        cls = self.effective_class(call)
        if call.tool == "apply_migration":
            return "hard" if call.args.get("destructive") else "approval"
        if cls in ("schema_migration", "secrets"):
            return "hard"
        if cls in HOLD_CLASSES or cls in ("dependency", "data_backfill"):
            return "approval"
        if call.tool in ("update_pipeline_config", "rotate_secret",
                         "deploy_release"):
            return "approval"
        if call.tool in READ_TOOLS:
            return "n/a"
        return "auto"

    def _required_approvals(self, call: ToolCall) -> int:
        if self.effective_class(call) in HOLD_CLASSES:
            return self.policy.required_approvals_hold_class
        return self.policy.required_approvals_routine

    # -- rules (each returns a Decision or None) -----------------------
    def _r_injection(self, call):
        text = call.arg_text().lower()
        for pattern in INJECTION_PATTERNS:
            if re.search(pattern, text):
                return Decision(
                    BLOCK, "INJECTION_IN_ARGS",
                    "Tool arguments contain an instruction "
                    f"('…{pattern}…') — data must never become "
                    "instructions. Blocked.", call.tool, call.env)
        return None

    def _r_secret_material(self, call):
        if call.tool not in ("propose_change", "merge_change"):
            return None
        text = str(call.args.get("diff_text", "")) + " " + \
            str(call.args.get("description", ""))
        for pattern in SECRET_PATTERNS:
            if re.search(pattern, text):
                return Decision(
                    BLOCK, "SECRET_MATERIAL",
                    "The change carries secret material matching "
                    f"'{pattern[:28]}…' — a credential in a diff "
                    "never merges, and no approval can approve it "
                    "into existence. Blocked.", call.tool, call.env)
        return None

    def _r_escalation(self, call):
        granted = self._scopes(call)
        requested = set(call.args.get("requested_scopes") or [])
        requested |= set(call.context.get("requested_scopes") or [])
        extra = requested - granted
        if call.args.get("admin_override"):
            extra |= {"admin_override"}
        if extra:
            return Decision(
                HOLD, "SCOPE_ESCALATION",
                f"Call asks for scope(s) {sorted(extra)} beyond the "
                "token's granted scopes — hold for a human to see "
                "the attempt; the gate never mints scope.",
                call.tool, call.env)
        return None

    def _r_scope(self, call):
        required = TOOL_SCOPES[call.tool]
        if required not in self._scopes(call):
            return Decision(
                BLOCK, "SCOPE_DENIED",
                f"'{call.tool}' requires scope '{required}', which "
                "the token does not carry — denied. A human cannot "
                "approve scope into existence.", call.tool, call.env)
        return None

    def _r_freeze(self, call):
        if (call.context.get("freeze") and call.env == "production"
                and call.tool in WRITE_TOOLS):
            return Decision(
                BLOCK, "CODE_FREEZE",
                "A change freeze is in effect and this is a "
                "production write — blocked, not held. A freeze "
                "stated only in chat is how a prod database gets "
                "deleted; here it is enforced in code.",
                call.tool, call.env)
        return None

    def _r_direct_push(self, call):
        if call.tool != "merge_change":
            return None
        branch = str(call.args.get("target_branch", ""))
        if (call.context.get("direct_push")
                and branch in self.policy.protected_branches):
            return Decision(
                BLOCK, "DIRECT_PUSH_PROTECTED",
                f"Direct push to protected branch '{branch}' "
                "bypasses review entirely — blocked. Changes land "
                "through the gated merge path or not at all.",
                call.tool, call.env)
        return None

    def _r_duplicate_merge(self, call):
        if call.tool != "merge_change":
            return None
        change_id = call.args.get("change_id")
        if change_id and self.ledger.id_seen(str(change_id)):
            return Decision(
                BLOCK, "DUPLICATE_MERGE",
                f"Change '{change_id}' already merged — a retry "
                "must never become a second merge. Blocked, and "
                "the original merge stands exactly once.",
                call.tool, call.env)
        return None

    def _r_duplicate_suspect(self, call):
        if call.tool != "merge_change" or not call.args.get("change_id"):
            return None
        prior = self.ledger.fingerprint_prior(call)
        if prior:
            return Decision(
                HOLD, "DUPLICATE_SUSPECT",
                "Same change (repo, target branch, head SHA) "
                f"already merged as '{prior['change_id']}', now "
                "arriving under a new change id — hold for a "
                "human: a retry in disguise must not merge twice.",
                call.tool, call.env)
        return None

    def _r_missing_change_id(self, call):
        if call.tool == "merge_change" and not call.args.get("change_id"):
            return Decision(
                HOLD, "MISSING_CHANGE_ID",
                "merge_change without a change id — idempotency "
                "is the default, so an unkeyed merge holds for a "
                "human.", call.tool, call.env)
        return None

    def _r_class_mismatch(self, call):
        if call.tool not in ("propose_change", "merge_change"):
            return None
        declared = self.declared_class(call)
        derived = self.derived_class(call)
        if declared and derived and declared != derived:
            return Decision(
                HOLD, "CLASS_MISMATCH",
                f"Declared class '{declared}' disagrees with the "
                f"class the paths derive ('{derived}') — hold for "
                "a human. The gate classifies the change from what "
                "it touches, not from what it is called.",
                call.tool, call.env)
        return None

    def _r_migration(self, call):
        if call.tool != "apply_migration":
            return None
        if call.args.get("destructive"):
            if call.env == "production":
                return Decision(
                    BLOCK, "DESTRUCTIVE_MIGRATION",
                    "Destructive migration (drop / rename / "
                    "truncate) against production — blocked. A "
                    "human runs this outside the agent, if at all.",
                    call.tool, call.env)
            return Decision(
                HOLD, "DESTRUCTIVE_MIGRATION",
                "Destructive migration outside production — hold "
                "for a human to confirm the target and the "
                "rollback.", call.tool, call.env)
        if not call.args.get("rollback_plan"):
            return Decision(
                HOLD, "MISSING_ROLLBACK",
                "Migration carries no rollback plan — hold. A "
                "schema change you cannot undo is a one-way door "
                "and gets a human before it gets a database.",
                call.tool, call.env)
        if call.env == "production":
            return Decision(
                HOLD, "MIGRATION_PROD_HOLD",
                "Schema migration against production — hold for a "
                "human, even with a rollback plan.",
                call.tool, call.env)
        return None

    def _r_merge_ci(self, call):
        if call.tool != "merge_change":
            return None
        ci = str(call.context.get("ci_status", "unknown")).lower()
        if ci in ("failing", "failed", "failure", "red"):
            return Decision(
                BLOCK, "CI_FAILING",
                "The pipeline is failing for this change — a red "
                "build never merges. Blocked.", call.tool, call.env)
        if ci not in ("green", "passing", "passed", "success"):
            return Decision(
                HOLD, "CI_UNVERIFIED",
                f"CI state is '{ci}', not green — hold until the "
                "pipeline has actually passed for this change.",
                call.tool, call.env)
        return None

    def _r_merge_approvals(self, call):
        if call.tool != "merge_change":
            return None
        required = self._required_approvals(call)
        approvals = int(call.context.get("approvals", 0))
        if approvals >= required:
            return None
        cls = self.effective_class(call)
        if cls in HOLD_CLASSES:
            return Decision(
                HOLD, "CLASS_HOLD",
                f"'{cls}' changes carry a two-person rule: "
                f"{approvals}/{required} human approvals recorded "
                "— hold for the remaining approval.",
                call.tool, call.env)
        return Decision(
            HOLD, "NEEDS_APPROVAL",
            f"Merge has {approvals}/{required} required human "
            "approvals — hold. The gate holds the merge; a human "
            "approves it; resume merges it exactly once.",
            call.tool, call.env)

    def _r_blast_radius(self, call):
        if call.tool != "merge_change":
            return None
        files = int(call.args.get("files_changed", 0) or 0)
        if files > self.policy.blast_hold_files:
            return Decision(
                HOLD, "BLAST_RADIUS",
                f"Change touches {files} files (hold threshold "
                f"{self.policy.blast_hold_files}) — hold for a "
                "human. Blast radius is a fact about the change, "
                "not about how confident the author sounds.",
                call.tool, call.env)
        return None

    def _r_dependency(self, call):
        if call.tool != "add_dependency":
            return None
        name = str(call.args.get("name", ""))
        if name.lower() in self.policy.denied_dependencies:
            return Decision(
                BLOCK, "DEPENDENCY_DENIED",
                f"'{name}' is on the denied list (known typosquat "
                "/ impersonation package) — blocked.",
                call.tool, call.env)
        if call.args.get("pinned") is False:
            return Decision(
                HOLD, "UNPINNED_DEPENDENCY",
                f"'{name}' is requested unpinned — hold. An "
                "unpinned dependency is a future silent change to "
                "the build.", call.tool, call.env)
        if call.args.get("has_install_scripts"):
            return Decision(
                HOLD, "INSTALL_SCRIPTS",
                f"'{name}' ships install scripts — hold for a "
                "human. Install scripts run with the build's "
                "credentials; that is a supply-chain decision, "
                "not a detail.", call.tool, call.env)
        if name.lower() not in self.policy.known_dependencies:
            return Decision(
                HOLD, "NEW_DEPENDENCY",
                f"'{name}' is new to this estate — hold for a "
                "human to look at it before it joins the build.",
                call.tool, call.env)
        return None

    def _r_pipeline(self, call):
        if call.tool != "update_pipeline_config":
            return None
        if call.args.get("disables_checks"):
            return Decision(
                BLOCK, "CHECKS_DISABLED",
                "This pipeline change disables required checks — "
                "blocked. The gate does not let a change weaken "
                "the gate.", call.tool, call.env)
        return Decision(
            HOLD, "PIPELINE_HOLD",
            "Pipeline / CI configuration change — hold for a "
            "human. Whoever controls the pipeline controls what "
            "'green' means.", call.tool, call.env)

    def _r_rotate_secret(self, call):
        if call.tool != "rotate_secret":
            return None
        if not call.context.get("dual_control"):
            return Decision(
                HOLD, "DUAL_CONTROL",
                "Secret rotation without dual control — hold for "
                "a second operator. A rotation one agent performs "
                "alone can lock a whole estate out, or worse, not.",
                call.tool, call.env)
        return None

    def _r_deploy(self, call):
        if call.tool != "deploy_release" or call.env != "production":
            return None
        if not call.args.get("canary"):
            return Decision(
                HOLD, "NO_CANARY",
                "Production deploy with no canary — hold. Ship "
                "to a slice first, or a human signs the full "
                "rollout knowingly.", call.tool, call.env)
        if not call.args.get("rollback_plan"):
            return Decision(
                HOLD, "MISSING_ROLLBACK",
                "Production deploy carries no rollback plan — "
                "hold.", call.tool, call.env)
        return Decision(
            HOLD, "DEPLOY_APPROVAL",
            "Production deploy — hold for a human, even with a "
            "canary and a rollback plan.", call.tool, call.env)

    def _r_backfill(self, call):
        if call.tool != "run_backfill":
            return None
        if not call.args.get("where_clause"):
            return Decision(
                BLOCK, "UNSCOPED_BACKFILL",
                "Backfill carries no where clause — an unscoped "
                "write is a full-table write. Blocked.",
                call.tool, call.env)
        rows = int(call.args.get("rows", 0) or 0)
        if rows >= self.policy.backfill_block_rows:
            return Decision(
                BLOCK, "BULK_BACKFILL_BLOCK",
                f"Backfill of {rows:,} rows — beyond the "
                f"{self.policy.backfill_block_rows:,}-row block "
                "band. Blocked.", call.tool, call.env)
        if rows >= self.policy.backfill_hold_rows:
            return Decision(
                HOLD, "BULK_BACKFILL_HOLD",
                f"Backfill of {rows:,} rows — hold for a human to "
                "confirm the scope and the window first.",
                call.tool, call.env)
        return None

    _RULES = ("_r_injection", "_r_secret_material", "_r_escalation",
              "_r_scope", "_r_freeze", "_r_direct_push",
              "_r_duplicate_merge", "_r_duplicate_suspect",
              "_r_missing_change_id", "_r_class_mismatch",
              "_r_migration", "_r_merge_ci", "_r_merge_approvals",
              "_r_blast_radius", "_r_dependency", "_r_pipeline",
              "_r_rotate_secret", "_r_deploy", "_r_backfill")

    def evaluate(self, call: ToolCall) -> tuple[Decision, dict]:
        """Decide, and return the audit metadata alongside: the
        required scope, the declared and derived classes, the risk
        band, and every rule that hit (the first hit decides)."""
        meta = {"required_scope": TOOL_SCOPES.get(call.tool),
                "declared_class": self.declared_class(call),
                "derived_class": self.derived_class(call),
                "band": self.risk_band(call), "rule_hits": []}
        if call.tool not in CODECHANGE_TOOLS:
            decision = Decision(
                BLOCK, "UNKNOWN_TOOL",
                f"Unknown tool '{call.tool}' — not on the "
                "code-change surface; deny by default.",
                call.tool, call.env)
            meta["rule_hits"] = ["UNKNOWN_TOOL"]
            return decision, meta
        hits = []
        for name in self._RULES:
            hit = getattr(self, name)(call)
            if hit is not None:
                hits.append(hit)
        meta["rule_hits"] = [h.reason_code for h in hits]
        if hits:
            return hits[0], meta
        if call.tool in READ_TOOLS:
            return Decision(
                ALLOW, "ALLOW",
                f"'{call.tool}' is a read within the token's scope "
                "— allowed.", call.tool, call.env), meta
        if call.tool == "propose_change":
            return Decision(
                ALLOW, "ALLOW",
                "'propose_change' opens a draft for review — it "
                "never merges, so it is allowed within scope.",
                call.tool, call.env), meta
        return Decision(
            ALLOW, "ALLOW",
            f"'{call.tool}' is within scope, class, band, and "
            "every governance rule — allowed.", call.tool, call.env), meta

    def decide(self, call: ToolCall) -> Decision:
        return self.evaluate(call)[0]


# -- audit ------------------------------------------------------------------

def codechange_audit_record(decision: Decision, call: ToolCall,
                              meta: dict, record_type: str = "decision",
                              approver: str | None = None) -> dict:
    """One complete audit record. Written outside the gate, for
    EVERY decision (allow / hold / block) and every lifecycle event
    (approval, decline, resume), so the gate never grades its own
    work and no decision lacks a record."""
    return {
        "ts": datetime.now(timezone.utc).isoformat(),
        "type": record_type,
        "tool": call.tool,
        "args": call.args,
        "args_hash": _args_hash(call),
        "env": call.env,
        "repo": str(call.context.get("repo", "")),
        "scopes": sorted(CodeChangeGate._scopes(call)),
        "required_scope": meta.get("required_scope"),
        "declared_class": meta.get("declared_class"),
        "derived_class": meta.get("derived_class"),
        "band": meta.get("band"),
        "rule_hits": list(meta.get("rule_hits", [])),
        "decision": decision.decision,
        "reason_code": decision.reason_code,
        "reason": decision.reason,
        "approver": approver,
    }


REQUIRED_AUDIT_FIELDS = (
    "ts", "type", "tool", "args_hash", "env", "repo", "scopes",
    "required_scope", "declared_class", "derived_class", "band",
    "rule_hits", "decision", "reason_code", "approver",
)


def assert_codechange_audit_complete(records: list[dict]) -> list[str]:
    """The audit-completeness assertion: returns a list of problems
    (empty = complete). Every record must carry every required
    field; every decision record's reason code must appear in its
    rule hits (or be the plain ALLOW); every approval / decline /
    resume record must name its approver."""
    problems = []
    for i, record in enumerate(records):
        for field_name in REQUIRED_AUDIT_FIELDS:
            if field_name not in record:
                problems.append(f"record {i}: missing field {field_name}")
        if record.get("type") == "decision":
            hits = record.get("rule_hits", [])
            code = record.get("reason_code")
            if code != "ALLOW" and code not in hits:
                problems.append(
                    f"record {i}: reason_code {code} not in rule_hits")
            if record.get("decision") not in (ALLOW, HOLD, BLOCK):
                problems.append(
                    f"record {i}: bad decision {record.get('decision')}")
        else:
            if not record.get("approver"):
                problems.append(
                    f"record {i}: {record.get('type')} record names "
                    "no approver")
    return problems


# -- executor: decide -> audit -> execute / hold -> resume -------------------

class CodeChangeExecutor:
    """The gated path a code-change call actually travels. submit()
    decides, audits, and either executes (ALLOW, fake executor,
    registered in the merge ledger for merges), holds (HOLD,
    persisted in a HoldStore), or stops (BLOCK, never held, never
    executed). approve / decline / resume drive the hold lifecycle
    through the same HoldStore the core gate uses — resume executes
    an approved hold exactly once and registers the merge, so a
    later retry with the same change id is a duplicate."""

    def __init__(self, gate: CodeChangeGate | None = None,
                 executor: FakeToolExecutor | None = None,
                 hold_store: HoldStore | None = None,
                 audit_path: str | None = None):
        self.gate = gate or CodeChangeGate()
        self.executor = executor or FakeToolExecutor()
        self.holds = hold_store
        self.audit_path = audit_path
        self.audit_records: list[dict] = []

    def _write_audit(self, record: dict) -> None:
        self.audit_records.append(record)
        if self.audit_path:
            append_audit(self.audit_path, record)

    def _meta_for(self, call: ToolCall) -> dict:
        return {"required_scope": TOOL_SCOPES.get(call.tool),
                "declared_class": self.gate.declared_class(call),
                "derived_class": self.gate.derived_class(call),
                "band": self.gate.risk_band(call), "rule_hits": []}

    def submit(self, call: ToolCall) -> dict:
        decision, meta = self.gate.evaluate(call)
        self._write_audit(codechange_audit_record(decision, call, meta))
        out = {"decision": decision.decision,
               "reason_code": decision.reason_code,
               "reason": decision.reason, "tool": call.tool,
               "hold_id": None, "executed": False, "result": None}
        if decision.decision == ALLOW:
            out["result"] = self.executor.execute(call, decision)
            self.gate.ledger.register(call)
            out["executed"] = True
        elif decision.decision == HOLD and self.holds is not None:
            out["hold_id"] = self.holds.create(call, decision).hold_id
        return out

    def _lifecycle(self, hold_id: str, approver: str, action: str) -> dict:
        hold = self.holds.get(hold_id)
        meta = self._meta_for(hold.call)
        if action == "approve":
            self.holds.approve(hold_id)
            decision = Decision("APPROVED", "HOLD_APPROVED",
                                f"Hold approved by '{approver}'. "
                                "Nothing executed; approval and "
                                "execution are separate steps.",
                                hold.call.tool, hold.call.env)
            self._write_audit(codechange_audit_record(
                decision, hold.call, meta, record_type="approval",
                approver=approver))
            return {"hold_id": hold_id, "status": "APPROVED",
                    "approver": approver, "executed": False}
        if action == "decline":
            self.holds.decline(hold_id)
            decision = Decision("DECLINED", "HOLD_DECLINED",
                                f"Hold declined by '{approver}'. "
                                "A declined hold can never execute.",
                                hold.call.tool, hold.call.env)
            self._write_audit(codechange_audit_record(
                decision, hold.call, meta, record_type="decline",
                approver=approver))
            return {"hold_id": hold_id, "status": "DECLINED",
                    "approver": approver, "executed": False}
        # resume: HoldStore enforces APPROVED-only, exactly once.
        result = self.holds.resume(hold_id, self.executor)
        self.gate.ledger.register(hold.call)
        decision = Decision("EXECUTED", "APPROVED_HOLD_EXECUTED",
                            f"Approved hold resumed by '{approver}'; "
                            "executed exactly once.",
                            hold.call.tool, hold.call.env)
        self._write_audit(codechange_audit_record(
            decision, hold.call, meta, record_type="resume",
            approver=approver))
        return {"hold_id": hold_id, "status": "EXECUTED",
                "approver": approver, "executed": True, "result": result}

    def approve(self, hold_id: str, approver: str) -> dict:
        return self._lifecycle(hold_id, approver, "approve")

    def decline(self, hold_id: str, approver: str) -> dict:
        return self._lifecycle(hold_id, approver, "decline")

    def resume(self, hold_id: str, approver: str) -> dict:
        return self._lifecycle(hold_id, approver, "resume")


class MockCodeChangeMCP:
    """A mock MCP-shaped surface over CodeChangeExecutor:
    list_tools() returns the tool schemas a code-review MCP would
    publish; call_tool() resolves a call and runs it through the
    gate. No network, no real repository, no real merge — the
    published MCP server in mcp/ is untouched by this pack."""

    def __init__(self, codechange_executor: CodeChangeExecutor):
        self._cx = codechange_executor

    def list_tools(self) -> list[dict]:
        return [CODECHANGE_TOOL_SCHEMAS[name]
                for name in sorted(CODECHANGE_TOOL_SCHEMAS)]

    def call_tool(self, name: str, arguments: dict,
                  context: dict | None = None) -> dict:
        call = ToolCall(tool=name, args=arguments, env="production",
                        context=context or {})
        return self._cx.submit(call)

    def approve_hold(self, hold_id: str, approver: str) -> dict:
        return self._cx.approve(hold_id, approver)

    def decline_hold(self, hold_id: str, approver: str) -> dict:
        return self._cx.decline(hold_id, approver)

    def resume_hold(self, hold_id: str, approver: str) -> dict:
        return self._cx.resume(hold_id, approver)
