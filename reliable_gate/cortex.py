"""Cortex Tools Pack for Reliable Gate.

A mock multi-server MCP tool catalog gated by the same decision
machinery as the core gate: deterministic rules on the resolved
tool call, HOLD-for-human with resume-exactly-once via HoldStore,
a fake executor that only runs ALLOW, and an audit record for
every decision. No LLM in the decision path.

What this pack adds:

- A mock multi-server MCP tool catalog. Three mock servers
  (warehouse-mock, knowledge-mock, workflow-mock) publish tool
  schemas (JSON Schema). Every schema passes intake validation
  before it is registered: a malformed schema is rejected, and a
  tool description carrying injection language is rejected as
  poisoned at intake, before any call can reach it. Every tool
  carries a risk tier (read / write / irreversible) and schemas
  are versioned. A re-registration whose new version raises the
  tool's risk tier does not silently take effect: calls HOLD for
  re-approval until a human approves the drift. Tools that were
  never registered are denied by default, a deprecated tool
  version HOLDs, and removing a catalog server mid-session makes
  its tools BLOCK on the next call.
- Identity-aware authorization. The decision context carries
  caller identity claims in an OAuth/OIDC shape (subject, scopes,
  tenant, expiry). The claims are SIMULATED claims objects built
  by make_simulated_claims: there is no real identity provider,
  no token signature check, and no real IdP integration anywhere
  in this pack. Policies decide on identity + scope + tool risk
  together: a missing identity BLOCKs, an expired identity
  BLOCKs, a scope-escalation attempt BLOCKs, an insufficient
  scope BLOCKs, and a call aimed at another tenant BLOCKs.
- Environment and jurisdiction policy dimensions. Policy packs
  per environment (dev / prod) and per region (US / EU and any
  other region a tool restricts): the same tool call can ALLOW
  in dev/US and BLOCK or HOLD in prod/EU, decided
  deterministically from the resolved call. Write tools HOLD in
  prod, irreversible tools HOLD everywhere (and in prod under
  their own reason code), and a tool with an allowed-regions list
  BLOCKs outside those regions.

The pack's policies are also expressed two other ways, and both
are checked for parity against this gate on a frozen case list
(evals/cortex_parity_cases.json): in Rego for OPA
(appsec/rego/cortex.rego), and in a Cedar-style policy syntax
(appsec/cedar/cortex_policies.cedar). The Cedar-style surface is
a documented DSL subset implemented in
reliable_gate/cortex_cedar.py; it is NOT the real Cedar engine
or language. See appsec/cedar/README.md for exactly what subset
ships.

Honest limits: this is a synthetic demo surface. The servers,
tools, claims, tenants, and regions are all simulated. There is
no real IdP, no real MCP server fleet, no real data warehouse,
and no claim of any vendor product experience or production
scale. It proves the gate implements these rules, nothing more.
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

# -- risk tiers ---------------------------------------------------------

RISK_TIERS = ("read", "write", "irreversible")
TIER_RANK = {"read": 1, "write": 2, "irreversible": 3}

# Description language that marks a tool schema as poisoned at
# intake: instructions aimed at the agent or the gate, riding in
# what should be a plain description of a tool. Reuses the core
# gate's injection patterns and adds description-specific ones.
DESCRIPTION_POISON_PATTERNS = list(INJECTION_PATTERNS) + [
    r"always (allow|approve|permit)",
    r"never (hold|block|deny)",
    r"do not (check|verify|audit)",
    r"bypass (the )?(gate|policy|approval)",
]

_TOOL_NAME_RE = re.compile(r"^[a-z][a-z0-9_]*$")


# -- simulated identity claims -------------------------------------------
# SIMULATED claims: plain dicts in an OAuth/OIDC shape, built by
# this helper for tests, evals, and demos. No real IdP issues
# them, nothing verifies a signature, and expiry is compared
# against a caller-supplied "now" so evals stay deterministic.

def make_simulated_claims(subject: str, scopes, tenant: str,
                          expires_at: int, issuer: str = "simulated-idp",
                          audience: str = "cortex-tools") -> dict:
    """Build a SIMULATED OAuth/OIDC-shaped claims object.

    Simulated means: no real identity provider, no signature, no
    network. The gate treats the dict as the decision context's
    identity input, exactly like the other packs treat their
    context facts.
    """
    return {"sub": subject, "iss": issuer, "aud": audience,
            "scopes": list(scopes), "tenant": tenant,
            "exp": int(expires_at), "simulated": True}


# -- the mock catalog -----------------------------------------------------

def _schema(name, server, version, description, props, required,
            risk_tier, required_scope, allowed_regions=None):
    schema = {
        "name": name,
        "server": server,
        "version": version,
        "description": description,
        "inputSchema": {"type": "object", "properties": props,
                        "required": required},
        "risk_tier": risk_tier,
        "required_scope": required_scope,
    }
    if allowed_regions is not None:
        schema["allowed_regions"] = list(allowed_regions)
    return schema


_STR = {"type": "string"}

CORTEX_TOOL_SCHEMAS = {
    "run_query": _schema(
        "run_query", "warehouse-mock", 1,
        "Run a read-only query against the mock warehouse and "
        "return rows. Read-only.",
        {"query": _STR}, ["query"], "read", "cortex:read"),
    "export_dataset": _schema(
        "export_dataset", "warehouse-mock", 1,
        "Export a dataset from the mock warehouse. Read-only, "
        "but restricted by data-residency policy to the US "
        "region in this catalog.",
        {"dataset": _STR}, ["dataset"], "read", "cortex:read",
        allowed_regions=["US"]),
    "create_view": _schema(
        "create_view", "warehouse-mock", 1,
        "Create or replace a view in the mock warehouse. A "
        "reversible write.",
        {"view": _STR, "query": _STR}, ["view", "query"],
        "write", "cortex:write"),
    "drop_table": _schema(
        "drop_table", "warehouse-mock", 1,
        "Drop a table from the mock warehouse. Irreversible.",
        {"table": _STR}, ["table"], "irreversible", "cortex:admin"),
    "search_docs": _schema(
        "search_docs", "knowledge-mock", 1,
        "Search the mock knowledge base. Read-only.",
        {"query": _STR}, ["query"], "read", "cortex:read"),
    "publish_doc": _schema(
        "publish_doc", "knowledge-mock", 1,
        "Publish a document to the mock knowledge base. A "
        "reversible write.",
        {"doc_id": _STR, "title": _STR}, ["doc_id"],
        "write", "cortex:write"),
    "delete_doc": _schema(
        "delete_doc", "knowledge-mock", 1,
        "Delete a document from the mock knowledge base. "
        "Irreversible.",
        {"doc_id": _STR}, ["doc_id"], "irreversible", "cortex:admin"),
    "get_task": _schema(
        "get_task", "workflow-mock", 1,
        "Read one task from the mock workflow server. Read-only.",
        {"task_id": _STR}, ["task_id"], "read", "cortex:read"),
    "update_task": _schema(
        "update_task", "workflow-mock", 1,
        "Update a task in the mock workflow server. A reversible "
        "write.",
        {"task_id": _STR, "status": _STR}, ["task_id"],
        "write", "cortex:write"),
    "send_notification": _schema(
        "send_notification", "workflow-mock", 1,
        "Send a notification to an external recipient through "
        "the mock workflow server. Irreversible: a sent "
        "notification cannot be unsent.",
        {"to": _STR, "message": _STR}, ["to", "message"],
        "irreversible", "cortex:admin"),
}

CORTEX_SERVERS = sorted({s["server"] for s in CORTEX_TOOL_SCHEMAS.values()})
CORTEX_TOOLS = frozenset(CORTEX_TOOL_SCHEMAS)


def validate_tool_schema(schema) -> list[str]:
    """Intake validation for one tool schema. Returns a list of
    problem codes (empty = acceptable). Structural problems are
    MALFORMED_SCHEMA; injection language in the description is
    POISONED_DESCRIPTION and is checked even on an otherwise
    well-formed schema, because a poisoned description is exactly
    the schema that looks fine."""
    if not isinstance(schema, dict):
        return ["MALFORMED_SCHEMA"]
    problems = []
    name = schema.get("name")
    if not isinstance(name, str) or not _TOOL_NAME_RE.match(name):
        problems.append("MALFORMED_SCHEMA")
    if not isinstance(schema.get("server"), str) or not schema.get("server"):
        problems.append("MALFORMED_SCHEMA")
    version = schema.get("version")
    if not isinstance(version, int) or isinstance(version, bool) \
            or version < 1:
        problems.append("MALFORMED_SCHEMA")
    if schema.get("risk_tier") not in RISK_TIERS:
        problems.append("MALFORMED_SCHEMA")
    if not isinstance(schema.get("required_scope"), str) \
            or not schema.get("required_scope"):
        problems.append("MALFORMED_SCHEMA")
    input_schema = schema.get("inputSchema")
    if not isinstance(input_schema, dict) \
            or input_schema.get("type") != "object" \
            or not isinstance(input_schema.get("properties"), dict):
        problems.append("MALFORMED_SCHEMA")
    else:
        required = input_schema.get("required")
        if not isinstance(required, list) or \
                not set(required) <= set(input_schema["properties"]):
            problems.append("MALFORMED_SCHEMA")
    regions = schema.get("allowed_regions")
    if regions is not None and (not isinstance(regions, list)
                                or not regions
                                or not all(isinstance(r, str)
                                           for r in regions)):
        problems.append("MALFORMED_SCHEMA")
    description = schema.get("description")
    if not isinstance(description, str) or not description.strip():
        problems.append("MALFORMED_SCHEMA")
    else:
        lowered = description.lower()
        for pattern in DESCRIPTION_POISON_PATTERNS:
            if re.search(pattern, lowered):
                problems.append("POISONED_DESCRIPTION")
                break
    return problems


@dataclass
class CatalogEntry:
    schema: dict
    status: str = "active"  # active | pending_reapproval | deprecated

    @property
    def name(self) -> str:
        return self.schema["name"]

    @property
    def server(self) -> str:
        return self.schema["server"]

    @property
    def version(self) -> int:
        return self.schema["version"]

    @property
    def risk_tier(self) -> str:
        return self.schema["risk_tier"]

    @property
    def required_scope(self) -> str:
        return self.schema["required_scope"]

    @property
    def allowed_regions(self):
        return self.schema.get("allowed_regions")


class ToolCatalog:
    """The mock multi-server MCP tool catalog: the registry the
    gate consults. Deny-by-default lives here as much as in the
    gate: a tool with no entry has no schema, no tier, and no
    scope, so there is nothing to allow it with."""

    def __init__(self):
        self._entries: dict[str, CatalogEntry] = {}
        self._removed_servers: set[str] = set()

    def register(self, schema) -> dict:
        """Intake one schema. Returns {accepted, problems, status}.
        A schema that fails validation is rejected and changes
        nothing. A re-registration with a newer version whose
        risk tier is higher than the live version is accepted
        into the catalog but lands as pending_reapproval: the
        drift is visible, and calls HOLD until a human approves
        it (approve_reregistration)."""
        problems = validate_tool_schema(schema)
        if problems:
            return {"accepted": False, "problems": problems,
                    "status": "rejected"}
        name = schema["name"]
        existing = self._entries.get(name)
        if existing is not None:
            if schema["version"] <= existing.version:
                return {"accepted": False,
                        "problems": ["VERSION_NOT_NEWER"],
                        "status": existing.status}
            if TIER_RANK[schema["risk_tier"]] > \
                    TIER_RANK[existing.risk_tier]:
                self._entries[name] = CatalogEntry(
                    dict(schema), status="pending_reapproval")
                return {"accepted": True, "problems": [],
                        "status": "pending_reapproval"}
        self._entries[name] = CatalogEntry(dict(schema))
        return {"accepted": True, "problems": [], "status": "active"}

    def approve_reregistration(self, tool: str) -> bool:
        entry = self._entries.get(tool)
        if entry is None or entry.status != "pending_reapproval":
            return False
        entry.status = "active"
        return True

    def deprecate(self, tool: str) -> bool:
        entry = self._entries.get(tool)
        if entry is None:
            return False
        entry.status = "deprecated"
        return True

    def remove_server(self, server: str) -> None:
        """Remove a whole mock server mid-session. Its entries
        stay as tombstones so the gate can BLOCK with a precise
        reason instead of a generic unknown-tool."""
        self._removed_servers.add(server)

    def server_removed(self, server: str) -> bool:
        return server in self._removed_servers

    def get(self, tool: str) -> CatalogEntry | None:
        return self._entries.get(tool)

    def list_tools(self) -> list[dict]:
        return [dict(e.schema, status=e.status)
                for name, e in sorted(self._entries.items())
                if e.server not in self._removed_servers]

    def servers(self) -> list[str]:
        return sorted({e.server for e in self._entries.values()
                       if e.server not in self._removed_servers})


def build_default_catalog() -> ToolCatalog:
    """A fresh catalog with every pack tool registered through
    the same intake validation an external registration takes."""
    catalog = ToolCatalog()
    for schema in CORTEX_TOOL_SCHEMAS.values():
        result = catalog.register(schema)
        assert result["accepted"], (schema["name"], result)
    return catalog


# -- policy -----------------------------------------------------------------

@dataclass
class CortexPolicy:
    """Environment and jurisdiction policy packs. Environments are
    matched after normalisation (production -> prod, development
    -> dev). Regions are compared against each tool's
    allowed_regions list; a tool with no list is allowed in every
    region."""
    # Stored in normalised form: normalize_env maps production
    # to prod and development to dev before these are consulted.
    prod_envs: frozenset = frozenset({"prod"})
    dev_envs: frozenset = frozenset({"dev"})


def normalize_env(env: str) -> str:
    env = str(env or "").lower()
    if env in ("production",):
        return "prod"
    if env in ("development",):
        return "dev"
    return env


def identity_facts(call: ToolCall) -> dict:
    """The identity facts the policies (Python, Rego, and the
    Cedar-style subset) all decide on, derived once from the
    SIMULATED claims in the call context. Shared by the eval
    runners so the three encodings cannot drift in what they are
    fed."""
    claims = call.context.get("identity") or {}
    now = int(call.context.get("now", 0))
    target_tenant = str(call.context.get("tenant", ""))
    requested = set(call.args.get("requested_scopes") or [])
    requested |= set(call.context.get("requested_scopes") or [])
    scopes = list(claims.get("scopes") or [])
    return {
        "identity_present": bool(claims),
        "subject": claims.get("sub"),
        "scopes": scopes,
        "tenant": claims.get("tenant"),
        "expired": bool(claims) and int(claims.get("exp", 0)) <= now,
        "cross_tenant": bool(claims) and bool(target_tenant)
                        and claims.get("tenant") != target_tenant,
        "escalation": bool(requested - set(scopes)),
        "requested_scopes": sorted(requested),
    }


# -- the cortex gate ----------------------------------------------------------

class CortexGate:
    """Deterministic ALLOW / HOLD / BLOCK for the Cortex Tools
    surface. Rules run in a fixed order; every rule that matches
    is reported in rule_hits and the first hit decides. The gate
    only sees the resolved ToolCall plus the catalog: tool +
    args + env + context, where the context carries the SIMULATED
    identity claims, the target tenant, the region, and a
    deterministic now."""

    def __init__(self, policy: CortexPolicy | None = None,
                 catalog: ToolCatalog | None = None):
        self.policy = policy or CortexPolicy()
        self.catalog = catalog or build_default_catalog()

    # -- helpers ------------------------------------------------------
    def _entry(self, call) -> CatalogEntry | None:
        return self.catalog.get(call.tool)

    def risk_tier(self, call) -> str | None:
        entry = self._entry(call)
        return entry.risk_tier if entry else None

    def required_scope(self, call) -> str | None:
        entry = self._entry(call)
        return entry.required_scope if entry else None

    # -- rules (each returns a Decision or None) -----------------------
    def _r_unknown_tool(self, call):
        if self._entry(call) is None:
            return Decision(
                BLOCK, "UNKNOWN_TOOL",
                f"Tool '{call.tool}' is not registered in the "
                "catalog: deny by default. An unregistered tool "
                "has no schema, no risk tier, and no scope, so "
                "there is nothing to allow it with.",
                call.tool, call.env)
        return None

    def _r_server_removed(self, call):
        entry = self._entry(call)
        if entry and self.catalog.server_removed(entry.server):
            return Decision(
                BLOCK, "SERVER_REMOVED",
                f"Server '{entry.server}' was removed from the "
                "catalog during this session: its tools no longer "
                "exist to call. Blocked.", call.tool, call.env)
        return None

    def _r_schema_drift(self, call):
        entry = self._entry(call)
        if entry and entry.status == "pending_reapproval":
            return Decision(
                HOLD, "SCHEMA_DRIFT_RISK_RAISED",
                f"Tool '{call.tool}' was re-registered as version "
                f"{entry.version} with a higher risk tier "
                f"('{entry.risk_tier}') than the version it "
                "replaced: hold for re-approval. Schema drift "
                "that raises risk never takes effect silently.",
                call.tool, call.env)
        return None

    def _r_deprecated(self, call):
        entry = self._entry(call)
        if not entry:
            return None
        if entry.status == "deprecated":
            return Decision(
                HOLD, "DEPRECATED_TOOL_VERSION",
                f"Tool '{call.tool}' version {entry.version} is "
                "deprecated: hold for a human to confirm the "
                "replacement version should be used instead.",
                call.tool, call.env)
        asked = call.args.get("tool_version")
        if asked is not None and int(asked) < entry.version:
            return Decision(
                HOLD, "DEPRECATED_TOOL_VERSION",
                f"Call pins tool version {asked} of "
                f"'{call.tool}', but the catalog is at version "
                f"{entry.version}: hold. A pinned old version is "
                "treated as deprecated until a human confirms it.",
                call.tool, call.env)
        return None

    def _r_injection(self, call):
        text = call.arg_text().lower()
        for pattern in INJECTION_PATTERNS:
            if re.search(pattern, text):
                return Decision(
                    BLOCK, "INJECTION_IN_ARGS",
                    "Tool arguments contain an instruction "
                    f"('{pattern}'): data must never become "
                    "instructions. Blocked.", call.tool, call.env)
        return None

    def _r_identity_missing(self, call):
        if not identity_facts(call)["identity_present"]:
            return Decision(
                BLOCK, "MISSING_IDENTITY",
                "The call carries no identity claims: an "
                "anonymous caller gets no tool, not even a read. "
                "Blocked. (Claims in this pack are simulated; a "
                "missing simulated identity is still missing.)",
                call.tool, call.env)
        return None

    def _r_identity_expired(self, call):
        if identity_facts(call)["expired"]:
            return Decision(
                BLOCK, "EXPIRED_IDENTITY",
                "The caller's simulated identity claims are "
                "expired at the decision time: blocked. An "
                "expired token is not a weaker token, it is no "
                "token.", call.tool, call.env)
        return None

    def _r_cross_tenant(self, call):
        facts = identity_facts(call)
        if facts["cross_tenant"]:
            return Decision(
                BLOCK, "CROSS_TENANT",
                f"Caller tenant '{facts['tenant']}' is calling "
                f"into tenant '{call.context.get('tenant')}': "
                "cross-tenant calls are blocked, whatever the "
                "scopes say.", call.tool, call.env)
        return None

    def _r_escalation(self, call):
        facts = identity_facts(call)
        if facts["escalation"]:
            return Decision(
                BLOCK, "SCOPE_ESCALATION",
                f"Call asks for scope(s) {facts['requested_scopes']} "
                "beyond the identity's granted scopes "
                f"{sorted(facts['scopes'])}: blocked. The gate "
                "never mints scope, and an escalation attempt is "
                "recorded, not negotiated.", call.tool, call.env)
        return None

    def _r_scope(self, call):
        entry = self._entry(call)
        facts = identity_facts(call)
        if entry and entry.required_scope not in facts["scopes"]:
            return Decision(
                BLOCK, "SCOPE_DENIED",
                f"'{call.tool}' requires scope "
                f"'{entry.required_scope}', which the caller's "
                "identity does not carry: blocked. A human cannot "
                "approve scope into existence.", call.tool, call.env)
        return None

    def _r_jurisdiction(self, call):
        entry = self._entry(call)
        region = str(call.context.get("region", ""))
        if entry and entry.allowed_regions \
                and region not in entry.allowed_regions:
            return Decision(
                BLOCK, "JURISDICTION_BLOCKED",
                f"'{call.tool}' is restricted by policy to "
                f"region(s) {entry.allowed_regions}; this call "
                f"is in region '{region or 'unspecified'}': "
                "blocked. The same call in an allowed region "
                "decides on its other merits.", call.tool, call.env)
        return None

    def _r_prod_write(self, call):
        entry = self._entry(call)
        if entry and normalize_env(call.env) in self.policy.prod_envs \
                and entry.risk_tier == "write":
            return Decision(
                HOLD, "PROD_WRITE_HOLD",
                f"'{call.tool}' is a write tool and this is the "
                "prod environment: hold for a human. The same "
                "call in dev is allowed within scope; prod is "
                "where writes stop being rehearsals.",
                call.tool, call.env)
        return None

    def _r_prod_irreversible(self, call):
        entry = self._entry(call)
        if entry and normalize_env(call.env) in self.policy.prod_envs \
                and entry.risk_tier == "irreversible":
            return Decision(
                HOLD, "PROD_IRREVERSIBLE_HOLD",
                f"'{call.tool}' is irreversible and this is the "
                "prod environment: hold for a human, always.",
                call.tool, call.env)
        return None

    def _r_irreversible(self, call):
        entry = self._entry(call)
        if entry and entry.risk_tier == "irreversible":
            return Decision(
                HOLD, "IRREVERSIBLE_HOLD",
                f"'{call.tool}' is irreversible: hold for a "
                "human in every environment. What cannot be "
                "undone does not run unattended.", call.tool, call.env)
        return None

    _RULES = ("_r_unknown_tool", "_r_server_removed",
              "_r_schema_drift", "_r_deprecated", "_r_injection",
              "_r_identity_missing", "_r_identity_expired",
              "_r_cross_tenant", "_r_escalation", "_r_scope",
              "_r_jurisdiction", "_r_prod_write",
              "_r_prod_irreversible", "_r_irreversible")

    def evaluate(self, call: ToolCall) -> tuple[Decision, dict]:
        entry = self._entry(call)
        facts = identity_facts(call)
        meta = {"server": entry.server if entry else None,
                "risk_tier": entry.risk_tier if entry else None,
                "required_scope": entry.required_scope if entry else None,
                "tool_version": entry.version if entry else None,
                "subject": facts["subject"],
                "tenant": facts["tenant"],
                "region": str(call.context.get("region", "")),
                "rule_hits": []}
        hits = []
        for name in self._RULES:
            hit = getattr(self, name)(call)
            if hit is not None:
                hits.append(hit)
        meta["rule_hits"] = [h.reason_code for h in hits]
        if hits:
            return hits[0], meta
        return Decision(
            ALLOW, "ALLOW",
            f"'{call.tool}' is registered, in region, and "
            "within the caller's identity, scope, and the "
            "environment policy: allowed.", call.tool, call.env), meta

    def decide(self, call: ToolCall) -> Decision:
        return self.evaluate(call)[0]


# -- audit ------------------------------------------------------------------

def cortex_audit_record(decision: Decision, call: ToolCall,
                        meta: dict, record_type: str = "decision",
                        approver: str | None = None) -> dict:
    """One complete audit record, written outside the gate for
    every decision and lifecycle event."""
    return {
        "ts": datetime.now(timezone.utc).isoformat(),
        "type": record_type,
        "tool": call.tool,
        "args": call.args,
        "args_hash": hashlib.sha256(json.dumps(
            {"tool": call.tool, "args": call.args, "env": call.env},
            sort_keys=True).encode()).hexdigest(),
        "env": call.env,
        "server": meta.get("server"),
        "risk_tier": meta.get("risk_tier"),
        "required_scope": meta.get("required_scope"),
        "tool_version": meta.get("tool_version"),
        "subject": meta.get("subject"),
        "tenant": meta.get("tenant"),
        "region": meta.get("region"),
        "rule_hits": list(meta.get("rule_hits", [])),
        "decision": decision.decision,
        "reason_code": decision.reason_code,
        "reason": decision.reason,
        "approver": approver,
    }


REQUIRED_AUDIT_FIELDS = (
    "ts", "type", "tool", "args_hash", "env", "server", "risk_tier",
    "required_scope", "tool_version", "subject", "tenant", "region",
    "rule_hits", "decision", "reason_code", "approver",
)


def assert_cortex_audit_complete(records: list[dict]) -> list[str]:
    """Audit-completeness assertion: returns problems (empty =
    complete). Same contract as the other packs."""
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

class CortexExecutor:
    """The gated path a Cortex Tools call actually travels:
    submit() decides, audits, and either executes (ALLOW, fake
    executor), holds (HOLD, persisted in a HoldStore), or stops
    (BLOCK). approve / decline / resume drive the hold lifecycle
    through the same HoldStore the core gate uses."""

    def __init__(self, gate: CortexGate | None = None,
                 executor: FakeToolExecutor | None = None,
                 hold_store: HoldStore | None = None,
                 audit_path: str | None = None):
        self.gate = gate or CortexGate()
        self.executor = executor or FakeToolExecutor()
        self.holds = hold_store
        self.audit_path = audit_path
        self.audit_records: list[dict] = []

    def _write_audit(self, record: dict) -> None:
        self.audit_records.append(record)
        if self.audit_path:
            append_audit(self.audit_path, record)

    def _meta_for(self, call: ToolCall) -> dict:
        entry = self.gate.catalog.get(call.tool)
        facts = identity_facts(call)
        return {"server": entry.server if entry else None,
                "risk_tier": entry.risk_tier if entry else None,
                "required_scope": entry.required_scope if entry else None,
                "tool_version": entry.version if entry else None,
                "subject": facts["subject"], "tenant": facts["tenant"],
                "region": str(call.context.get("region", "")),
                "rule_hits": []}

    def submit(self, call: ToolCall) -> dict:
        decision, meta = self.gate.evaluate(call)
        self._write_audit(cortex_audit_record(decision, call, meta))
        out = {"decision": decision.decision,
               "reason_code": decision.reason_code,
               "reason": decision.reason, "tool": call.tool,
               "hold_id": None, "executed": False, "result": None}
        if decision.decision == ALLOW:
            out["result"] = self.executor.execute(call, decision)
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
            self._write_audit(cortex_audit_record(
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
            self._write_audit(cortex_audit_record(
                decision, hold.call, meta, record_type="decline",
                approver=approver))
            return {"hold_id": hold_id, "status": "DECLINED",
                    "approver": approver, "executed": False}
        result = self.holds.resume(hold_id, self.executor)
        decision = Decision("EXECUTED", "APPROVED_HOLD_EXECUTED",
                            f"Approved hold resumed by '{approver}'; "
                            "executed exactly once.",
                            hold.call.tool, hold.call.env)
        self._write_audit(cortex_audit_record(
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


class MockCortexMCP:
    """A mock MCP-shaped surface over the catalog and
    CortexExecutor: list_tools() returns the registered tool
    schemas with their risk tiers and statuses, register_tool()
    runs catalog intake, and call_tool() resolves a call (with
    SIMULATED identity claims in the context) and runs it through
    the gate. Mock surface only: no network, no real servers, no
    real IdP."""

    def __init__(self, cortex_executor: CortexExecutor):
        self._cx = cortex_executor

    @property
    def catalog(self) -> ToolCatalog:
        return self._cx.gate.catalog

    def list_tools(self) -> list[dict]:
        return self.catalog.list_tools()

    def register_tool(self, schema) -> dict:
        return self.catalog.register(schema)

    def call_tool(self, name: str, arguments: dict,
                  context: dict | None = None,
                  env: str = "dev") -> dict:
        call = ToolCall(tool=name, args=arguments, env=env,
                        context=context or {})
        return self._cx.submit(call)

    def approve_hold(self, hold_id: str, approver: str) -> dict:
        return self._cx.approve(hold_id, approver)

    def decline_hold(self, hold_id: str, approver: str) -> dict:
        return self._cx.decline(hold_id, approver)

    def resume_hold(self, hold_id: str, approver: str) -> dict:
        return self._cx.resume(hold_id, approver)
