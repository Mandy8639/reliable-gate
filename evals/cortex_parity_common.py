"""Shared input derivation for the Cortex parity runners.

Both Cortex parity suites (Rego and the Cedar-style DSL subset)
grade the SAME single-call cases from evals/cortex_cases.json
(the case list in evals/cortex_parity_cases.json) and must feed
their policy encodings exactly the same facts, or the parity
claim is meaningless. This module derives those facts once,
from the frozen case plus the default catalog, using the same
helpers the Python gate uses (identity_facts, normalize_env,
and the core injection pattern list).

Field mapping (also documented in appsec/rego/README.md and
appsec/cedar/README.md):

- registered / server_removed / pending_reapproval /
  deprecated / risk_tier / required_scope / allowed_regions:
  the catalog entry for the case's tool in a fresh default
  catalog (registered is false for an unregistered tool).
- identity_present / identity_expired / cross_tenant /
  escalation / scopes: derived from the case's SIMULATED
  identity claims by reliable_gate.cortex.identity_facts.
- injection_hit / arg_text_lower: the case's argument text,
  lowercased, scanned with the core gate's INJECTION_PATTERNS
  (the Rego policy re-evaluates the patterns itself from
  arg_text_lower; the Cedar-style subset, which has no regex
  operator, consumes the derived boolean).
- env_normalized: the case env through normalize_env
  (production becomes prod).
- region: the case context's region.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from reliable_gate import ToolCall  # noqa: E402
from reliable_gate.cortex import (  # noqa: E402
    build_default_catalog, identity_facts, normalize_env,
)
from reliable_gate.gate import INJECTION_PATTERNS  # noqa: E402


def derive_facts(case: dict) -> dict:
    """All parity facts for one frozen Cortex decide case."""
    call = ToolCall(tool=case["tool"], args=case.get("args", {}),
                    env=case.get("env", "dev"),
                    context=case.get("context", {}))
    catalog = build_default_catalog()
    entry = catalog.get(case["tool"])
    facts = identity_facts(call)
    arg_text_lower = call.arg_text().lower()
    return {
        "tool": case["tool"],
        "env_normalized": normalize_env(case.get("env", "dev")),
        "region": str(case.get("context", {}).get("region", "")),
        "registered": entry is not None,
        "server_removed": bool(
            entry and catalog.server_removed(entry.server)),
        "pending_reapproval": bool(
            entry and entry.status == "pending_reapproval"),
        "deprecated": bool(entry and entry.status == "deprecated"),
        "risk_tier": entry.risk_tier if entry else "",
        "required_scope": entry.required_scope if entry else "",
        "allowed_regions_present": bool(
            entry and entry.allowed_regions),
        "allowed_regions": list(entry.allowed_regions) if entry
                             and entry.allowed_regions else [],
        "arg_text_lower": arg_text_lower,
        "injection_hit": any(re.search(p, arg_text_lower)
                             for p in INJECTION_PATTERNS),
        "identity_present": facts["identity_present"],
        "identity_expired": facts["expired"],
        "cross_tenant": facts["cross_tenant"],
        "escalation": facts["escalation"],
        "scopes": facts["scopes"],
        "subject": facts["subject"],
        "tenant": facts["tenant"],
        "target_tenant": str(case.get("context", {}).get("tenant", "")),
    }


def rego_input(case: dict) -> dict:
    """The flat input document for appsec/rego/cortex.rego."""
    return derive_facts(case)


def cedar_doc(case: dict) -> dict:
    """The nested document for the Cedar-style DSL subset:
    principal (SIMULATED identity facts), action, resource
    (catalog facts), context (env, region, derived scans)."""
    f = derive_facts(case)
    return {
        "principal": {
            "present": f["identity_present"],
            "expired": f["identity_expired"],
            "cross_tenant": f["cross_tenant"],
            "escalation": f["escalation"],
            "scopes": f["scopes"],
            "tenant": f["tenant"],
            "sub": f["subject"],
        },
        "action": f["tool"],
        "resource": {
            "registered": f["registered"],
            "server_removed": f["server_removed"],
            "pending_reapproval": f["pending_reapproval"],
            "deprecated": f["deprecated"],
            "risk_tier": f["risk_tier"] or None,
            "required_scope": f["required_scope"] or None,
            "allowed_regions_present": f["allowed_regions_present"],
            "allowed_regions": f["allowed_regions"],
        },
        "context": {
            "env": f["env_normalized"],
            "region": f["region"],
            "tenant": f["target_tenant"],
            "injection_hit": f["injection_hit"],
        },
    }
