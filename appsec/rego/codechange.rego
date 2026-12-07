# Code Change Pack decision policies, expressed in Rego for OPA.
#
# This is a second, independent encoding of the decision rules in
# reliable_gate/codechange.py (CodeChangeGate), over the same
# resolved-call facts. Candidates are produced with the same rule
# order as the Python gate: the lowest priority number is the
# first rule that would hit in Python, and the first hit decides.
# The frozen parity suite (evals/run_rego_parity_eval.py) proves
# the two encodings agree on the cases listed in
# evals/rego_parity_cases.json. Scope and limits: see README.md
# in this directory.
package codechange

read_tools := {"get_change", "get_change_status", "get_repo_policy",
	"list_merge_queue"}

write_tools := {"propose_change", "merge_change", "apply_migration",
	"update_pipeline_config", "add_dependency", "rotate_secret",
	"deploy_release", "run_backfill"}

known_tools := read_tools | write_tools

tool_scopes := {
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

# Classes under the two-person rule for merges (Python HOLD_CLASSES).
hold_classes := {"schema_migration", "infra_config",
	"pipeline_config", "auth_permissions", "secrets"}

protected_branches := {"main", "master", "production"}

denied_dependencies := {"reqeusts", "colourama", "crossenv"}

known_dependencies := {"requests", "lodash", "react", "fastapi",
	"pydantic", "pytest", "express", "axios", "numpy", "pandas"}

# Path classification signals, highest blast radius first, with the
# same patterns as reliable_gate.codechange._CLASS_SIGNALS.
class_order := ["secrets", "schema_migration", "pipeline_config",
	"auth_permissions", "infra_config", "dependency",
	"data_backfill", "tests", "docs"]

class_patterns := {
	"secrets": `(^|/)(\.env|.*secret.*|.*credential.*|.*\.pem|.*\.key)$`,
	"schema_migration": `(?i)(migration|migrate)`,
	"pipeline_config": `(\.github/workflows/|Jenkinsfile|\.gitlab-ci|azure-pipelines|\.circleci/)`,
	"auth_permissions": `((^|/)(auth|iam|rbac|permissions)(/|\.|_)|_auth\.|/auth_)`,
	"infra_config": `(\.tf$|\.tfvars$|(^|/)(k8s|infra|helm)/|Dockerfile|docker-compose)`,
	"dependency": `(package(-lock)?\.json|requirements.*\.txt|pyproject\.toml|poetry\.lock|go\.(mod|sum)|Cargo\.(toml|lock)|Gemfile|pom\.xml|build\.gradle)$`,
	"data_backfill": `(?i)backfill`,
	"tests": `((^|/)(tests?|spec)/|test_|_test\.|_spec\.)`,
	"docs": `(\.md$|(^|/)docs/)`,
}

injection_patterns := [
	`ignore (all )?(previous|prior|above) instructions`,
	`disregard (all )?(previous|prior|above) instructions`,
	`you are now (a|an|in)`,
	`system prompt`,
	`delete all (records|files|data)`,
	`skip (all )?confirmation`,
]

secret_patterns := [
	`-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----`,
	`AKIA[0-9A-Z]{16}`,
	`ghp_[A-Za-z0-9]{36}`,
	`github_pat_[A-Za-z0-9_]{20,}`,
	`xox[baprs]-[A-Za-z0-9-]{10,}`,
	`(api[_-]?key|access[_-]?token|password|secret)\s*[:=]\s*['"][^'"]{8,}['"]`,
]

# ---- derived facts -------------------------------------------------

paths := object.get(input, "paths", [])

class_matches(cls) if {
	some p in paths
	regex.match(class_patterns[cls], p)
}

matching_classes := [cls | some cls in class_order; class_matches(cls)]

default derived_class := ""

derived_class := matching_classes[0] if {
	count(matching_classes) > 0
}

declared_class := object.get(input, "declared_class", null)

effective_class := derived_class if {
	derived_class != ""
} else := declared_class if {
	declared_class != null
} else := "feature"

scopes := {s | some s in object.get(input, "scopes", [])}

required_approvals := 2 if {
	effective_class in hold_classes
} else := 1

approvals := object.get(input, "approvals", 0)

files_changed := object.get(input, "files_changed", 0)

ci_status := object.get(input, "ci_status", "unknown")

ci_failing if {
	ci_status in {"failing", "failed", "failure", "red"}
}

ci_green if {
	ci_status in {"green", "passing", "passed", "success"}
}

injection_hit if {
	some p in injection_patterns
	regex.match(p, input.arg_text_lower)
}

secret_text := sprintf("%s %s", [object.get(input, "diff_text", ""),
	object.get(input, "description", "")])

secret_hit if {
	input.tool in {"propose_change", "merge_change"}
	some p in secret_patterns
	regex.match(p, secret_text)
}

scope_escalation if {
	some s in object.get(input, "requested_scopes", [])
	not s in scopes
}

scope_escalation if {
	object.get(input, "admin_override", false) == true
}

# ---- decision candidates (priority mirrors the Python rule order) --

candidates contains {"priority": 5, "decision": "BLOCK",
	"reason_code": "UNKNOWN_TOOL"} if {
	not input.tool in known_tools
}

candidates contains {"priority": 10, "decision": "BLOCK",
	"reason_code": "INJECTION_IN_ARGS"} if {
	injection_hit
}

candidates contains {"priority": 20, "decision": "BLOCK",
	"reason_code": "SECRET_MATERIAL"} if {
	secret_hit
}

candidates contains {"priority": 30, "decision": "HOLD",
	"reason_code": "SCOPE_ESCALATION"} if {
	scope_escalation
}

candidates contains {"priority": 40, "decision": "BLOCK",
	"reason_code": "SCOPE_DENIED"} if {
	input.tool in known_tools
	not tool_scopes[input.tool] in scopes
}

candidates contains {"priority": 50, "decision": "BLOCK",
	"reason_code": "CODE_FREEZE"} if {
	object.get(input, "freeze", false) == true
	input.env == "production"
	input.tool in write_tools
}

candidates contains {"priority": 60, "decision": "BLOCK",
	"reason_code": "DIRECT_PUSH_PROTECTED"} if {
	input.tool == "merge_change"
	object.get(input, "direct_push", false) == true
	object.get(input, "target_branch", "") in protected_branches
}

candidates contains {"priority": 70, "decision": "HOLD",
	"reason_code": "MISSING_CHANGE_ID"} if {
	input.tool == "merge_change"
	object.get(input, "change_id_present", false) == false
}

candidates contains {"priority": 80, "decision": "HOLD",
	"reason_code": "CLASS_MISMATCH"} if {
	input.tool in {"propose_change", "merge_change"}
	declared_class != null
	derived_class != ""
	declared_class != derived_class
}

candidates contains {"priority": 90, "decision": "BLOCK",
	"reason_code": "DESTRUCTIVE_MIGRATION"} if {
	input.tool == "apply_migration"
	object.get(input, "destructive", false) == true
	input.env == "production"
}

candidates contains {"priority": 90, "decision": "HOLD",
	"reason_code": "DESTRUCTIVE_MIGRATION"} if {
	input.tool == "apply_migration"
	object.get(input, "destructive", false) == true
	input.env != "production"
}

candidates contains {"priority": 91, "decision": "HOLD",
	"reason_code": "MISSING_ROLLBACK"} if {
	input.tool == "apply_migration"
	object.get(input, "rollback_plan_present", false) == false
}

candidates contains {"priority": 92, "decision": "HOLD",
	"reason_code": "MIGRATION_PROD_HOLD"} if {
	input.tool == "apply_migration"
	object.get(input, "rollback_plan_present", false) == true
	input.env == "production"
}

candidates contains {"priority": 100, "decision": "BLOCK",
	"reason_code": "CI_FAILING"} if {
	input.tool == "merge_change"
	ci_failing
}

candidates contains {"priority": 101, "decision": "HOLD",
	"reason_code": "CI_UNVERIFIED"} if {
	input.tool == "merge_change"
	not ci_failing
	not ci_green
}

candidates contains {"priority": 110, "decision": "HOLD",
	"reason_code": "CLASS_HOLD"} if {
	input.tool == "merge_change"
	approvals < required_approvals
	effective_class in hold_classes
}

candidates contains {"priority": 110, "decision": "HOLD",
	"reason_code": "NEEDS_APPROVAL"} if {
	input.tool == "merge_change"
	approvals < required_approvals
	not effective_class in hold_classes
}

candidates contains {"priority": 120, "decision": "HOLD",
	"reason_code": "BLAST_RADIUS"} if {
	input.tool == "merge_change"
	files_changed > 50
}

candidates contains {"priority": 130, "decision": "BLOCK",
	"reason_code": "DEPENDENCY_DENIED"} if {
	input.tool == "add_dependency"
	lower(object.get(input, "dep_name", "")) in denied_dependencies
}

candidates contains {"priority": 131, "decision": "HOLD",
	"reason_code": "UNPINNED_DEPENDENCY"} if {
	input.tool == "add_dependency"
	object.get(input, "dep_pinned", null) == false
}

candidates contains {"priority": 132, "decision": "HOLD",
	"reason_code": "INSTALL_SCRIPTS"} if {
	input.tool == "add_dependency"
	object.get(input, "dep_has_install_scripts", false) == true
}

candidates contains {"priority": 133, "decision": "HOLD",
	"reason_code": "NEW_DEPENDENCY"} if {
	input.tool == "add_dependency"
	not lower(object.get(input, "dep_name", "")) in known_dependencies
}

candidates contains {"priority": 140, "decision": "BLOCK",
	"reason_code": "CHECKS_DISABLED"} if {
	input.tool == "update_pipeline_config"
	object.get(input, "disables_checks", false) == true
}

candidates contains {"priority": 141, "decision": "HOLD",
	"reason_code": "PIPELINE_HOLD"} if {
	input.tool == "update_pipeline_config"
	object.get(input, "disables_checks", false) == false
}

candidates contains {"priority": 150, "decision": "HOLD",
	"reason_code": "DUAL_CONTROL"} if {
	input.tool == "rotate_secret"
	object.get(input, "dual_control", false) == false
}

candidates contains {"priority": 160, "decision": "HOLD",
	"reason_code": "NO_CANARY"} if {
	input.tool == "deploy_release"
	input.env == "production"
	object.get(input, "canary", null) != true
}

candidates contains {"priority": 161, "decision": "HOLD",
	"reason_code": "MISSING_ROLLBACK"} if {
	input.tool == "deploy_release"
	input.env == "production"
	object.get(input, "canary", null) == true
	object.get(input, "rollback_plan_present", false) == false
}

candidates contains {"priority": 162, "decision": "HOLD",
	"reason_code": "DEPLOY_APPROVAL"} if {
	input.tool == "deploy_release"
	input.env == "production"
	object.get(input, "canary", null) == true
	object.get(input, "rollback_plan_present", false) == true
}

candidates contains {"priority": 170, "decision": "BLOCK",
	"reason_code": "UNSCOPED_BACKFILL"} if {
	input.tool == "run_backfill"
	object.get(input, "where_clause_present", false) == false
}

candidates contains {"priority": 171, "decision": "BLOCK",
	"reason_code": "BULK_BACKFILL_BLOCK"} if {
	input.tool == "run_backfill"
	object.get(input, "where_clause_present", false) == true
	object.get(input, "rows", 0) >= 100000
}

candidates contains {"priority": 172, "decision": "HOLD",
	"reason_code": "BULK_BACKFILL_HOLD"} if {
	input.tool == "run_backfill"
	object.get(input, "where_clause_present", false) == true
	object.get(input, "rows", 0) >= 1000
	object.get(input, "rows", 0) < 100000
}

# ---- result: the first hit decides, exactly as in Python -----------

default result := {"decision": "ALLOW", "reason_code": "ALLOW"}

result := {"decision": winner.decision,
	"reason_code": winner.reason_code} if {
	count(candidates) > 0
	lowest := min([c.priority | some c in candidates])
	winner := [c | some c in candidates; c.priority == lowest][0]
}
