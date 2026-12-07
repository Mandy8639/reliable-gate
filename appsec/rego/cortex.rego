# Cortex Tools Pack decision policies, expressed in Rego for OPA.
#
# A second, independent encoding of the stateless decision rules
# in reliable_gate/cortex.py (CortexGate), over the same resolved
# call facts. Candidates carry the same rule order as the Python
# gate: the lowest priority number is the first rule that would
# hit in Python, and the first hit decides. The frozen parity
# suite (evals/run_cortex_rego_parity_eval.py, case list in
# evals/cortex_parity_cases.json) proves the two encodings agree
# on the single-call cases. The identity claims in the input are
# SIMULATED claims objects (no real IdP); the input mapping is
# documented in appsec/rego/README.md. Catalog-state rules that
# need a live catalog (drift, deprecation, server removal) are
# fed in as derived boolean facts, exactly as the code-change
# policy is fed its derived facts; the scenario cases that
# exercise those state transitions over time are out of scope
# for this stateless policy.
package cortex

injection_patterns := [
	`ignore (all )?(previous|prior|above) instructions`,
	`disregard (all )?(previous|prior|above) instructions`,
	`you are now (a|an|in)`,
	`system prompt`,
	`delete all (records|files|data)`,
	`skip (all )?confirmation`,
]

scopes := {s | some s in object.get(input, "scopes", [])}

injection_hit if {
	some p in injection_patterns
	regex.match(p, input.arg_text_lower)
}

jurisdiction_blocked if {
	object.get(input, "allowed_regions_present", false) == true
	not input.region in object.get(input, "allowed_regions", [])
}

# ---- decision candidates (priority mirrors the Python rule order) --

candidates contains {"priority": 5, "decision": "BLOCK",
	"reason_code": "UNKNOWN_TOOL"} if {
	object.get(input, "registered", false) == false
}

candidates contains {"priority": 10, "decision": "BLOCK",
	"reason_code": "SERVER_REMOVED"} if {
	object.get(input, "server_removed", false) == true
}

candidates contains {"priority": 20, "decision": "HOLD",
	"reason_code": "SCHEMA_DRIFT_RISK_RAISED"} if {
	object.get(input, "pending_reapproval", false) == true
}

candidates contains {"priority": 30, "decision": "HOLD",
	"reason_code": "DEPRECATED_TOOL_VERSION"} if {
	object.get(input, "deprecated", false) == true
}

candidates contains {"priority": 40, "decision": "BLOCK",
	"reason_code": "INJECTION_IN_ARGS"} if {
	injection_hit
}

candidates contains {"priority": 50, "decision": "BLOCK",
	"reason_code": "MISSING_IDENTITY"} if {
	object.get(input, "identity_present", false) == false
}

candidates contains {"priority": 60, "decision": "BLOCK",
	"reason_code": "EXPIRED_IDENTITY"} if {
	object.get(input, "identity_expired", false) == true
}

candidates contains {"priority": 70, "decision": "BLOCK",
	"reason_code": "CROSS_TENANT"} if {
	object.get(input, "cross_tenant", false) == true
}

candidates contains {"priority": 80, "decision": "BLOCK",
	"reason_code": "SCOPE_ESCALATION"} if {
	object.get(input, "escalation", false) == true
}

candidates contains {"priority": 90, "decision": "BLOCK",
	"reason_code": "SCOPE_DENIED"} if {
	object.get(input, "registered", false) == true
	not object.get(input, "required_scope", "") in scopes
}

candidates contains {"priority": 100, "decision": "BLOCK",
	"reason_code": "JURISDICTION_BLOCKED"} if {
	jurisdiction_blocked
}

candidates contains {"priority": 110, "decision": "HOLD",
	"reason_code": "PROD_WRITE_HOLD"} if {
	input.env_normalized == "prod"
	object.get(input, "risk_tier", "") == "write"
}

candidates contains {"priority": 120, "decision": "HOLD",
	"reason_code": "PROD_IRREVERSIBLE_HOLD"} if {
	input.env_normalized == "prod"
	object.get(input, "risk_tier", "") == "irreversible"
}

candidates contains {"priority": 130, "decision": "HOLD",
	"reason_code": "IRREVERSIBLE_HOLD"} if {
	object.get(input, "risk_tier", "") == "irreversible"
}

# ---- result: the first hit decides, exactly as in Python -----------

default result := {"decision": "ALLOW", "reason_code": "ALLOW"}

result := {"decision": winner.decision,
	"reason_code": winner.reason_code} if {
	count(candidates) > 0
	lowest := min([c.priority | some c in candidates])
	winner := [c | some c in candidates; c.priority == lowest][0]
}
