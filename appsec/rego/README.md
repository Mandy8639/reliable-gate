# Rego / OPA parity for the Code Change Pack

`codechange.rego` is a second, independent encoding of the Code
Change Pack decision policies in Rego, evaluated with OPA. The
Python gate in `reliable_gate/codechange.py` stays the reference
implementation; this policy exists so the same rules can run in
policy-as-code tooling (an OPA sidecar, a CI policy step, an
admission controller) and so the two encodings can be checked
against each other mechanically.

## What is covered

The policy re-implements, in the same rule order as the Python
gate (first hit decides), every stateless decision rule of
`CodeChangeGate`:

- unknown tool on the surface: BLOCK
- injection patterns in the argument text: BLOCK
- secret material in a diff or description: BLOCK, using the same
  patterns as the Python `SECRET_PATTERNS` list
- scope escalation beyond the token's granted scopes: HOLD
- missing required scope for the tool: BLOCK
- code freeze on a production write: BLOCK
- direct push to a protected branch: BLOCK
- merge without a change id: HOLD
- declared class disagreeing with the path-derived class: HOLD
  (the path classification patterns are re-implemented in Rego
  too, in `class_patterns`, in the same priority order)
- migrations: destructive BLOCK in production and HOLD elsewhere,
  missing rollback HOLD, production HOLD
- merge CI state: failing BLOCK, unverified HOLD
- merge approvals: one approval for routine classes, two for the
  high-risk classes (schema migration, infra, pipeline config,
  auth/permissions, secrets), HOLD when short
- blast radius above 50 files: HOLD
- dependencies: denied typosquat BLOCK, unpinned HOLD, install
  scripts HOLD, new-to-the-estate HOLD
- pipeline config: disabling required checks BLOCK, any other
  pipeline change HOLD
- secret rotation without dual control: HOLD
- production deploys: no canary HOLD, no rollback plan HOLD,
  otherwise HOLD for approval; non-production deploys fall through
- backfills: unscoped BLOCK, at or above 100,000 rows BLOCK, at
  or above 1,000 rows HOLD

## What is not covered, honestly

- The six scenario cases in the frozen code-change suite are
  excluded. They are stateful sequences (merge, retry, approve,
  resume) whose outcomes depend on the merge ledger and the hold
  store. The Rego policy is a stateless decision function over
  one resolved call, so duplicate-merge detection (a retry BLOCK
  and the same head SHA under a new id HOLD) has no Rego
  counterpart here. Claiming parity on those cases would require
  feeding ledger state in as input, which would test the input
  builder more than the policy.
- Audit completeness, hold lifecycle, and execution are Python
  concerns; the Rego policy only returns a decision and a reason
  code.

## The parity suite

`evals/rego_parity_cases.json` (hash-locked by
`evals/rego_parity_cases.sha256`) lists the 49 single-call cases
from the frozen 55-case code-change suite that this policy
covers: all of them except the six scenarios.
`evals/run_rego_parity_eval.py` runs each case three ways and
asserts decision AND reason code agree: the frozen expectation,
the Python gate on a fresh instance, and `opa eval` on this
policy. If no `opa` binary is available the runner exits nonzero
with a clear message instead of skipping.

Run it locally with:

```
python3 -m evals.run_rego_parity_eval
```

## Input mapping

The runner derives the Rego input document from the same frozen
case data the Python eval uses (the case's tool, args, and
context). Field by field:

| Rego input field | Source in the frozen case |
| --- | --- |
| `tool`, `env` | case `tool`, case `env` |
| `scopes` | `context.scopes` |
| `requested_scopes` | `args.requested_scopes` plus `context.requested_scopes` |
| `admin_override` | `args.admin_override` (boolean, default false) |
| `arg_text_lower` | the Python gate's argument text: all arg values joined with spaces, lowercased (what the injection scan reads) |
| `diff_text`, `description` | `args.diff_text`, `args.description` (the secret scan reads the two joined with a space, as in Python) |
| `paths` | `args.paths` (the Rego policy derives the change class from these itself) |
| `declared_class` | `args.change_class` (null when absent) |
| `ci_status` | `context.ci_status`, lowercased (default `unknown`) |
| `approvals` | `context.approvals` (default 0) |
| `files_changed` | `args.files_changed` (default 0) |
| `freeze`, `direct_push` | `context.freeze`, `context.direct_push` (booleans) |
| `target_branch` | `args.target_branch` |
| `change_id_present` | whether `args.change_id` is non-empty |
| `destructive`, `rollback_plan_present` | `args.destructive`, whether `args.rollback_plan` is non-empty |
| `disables_checks` | `args.disables_checks` |
| `dep_name`, `dep_pinned`, `dep_has_install_scripts` | `args.name`, `args.pinned` (kept as true/false/null: Python holds only on an explicit unpinned false), `args.has_install_scripts` |
| `dual_control` | `context.dual_control` |
| `canary` | `args.canary` (kept as true/false/null: Python treats a missing canary as no canary) |
| `where_clause_present`, `rows` | whether `args.where_clause` is non-empty, `args.rows` |

The policy output is `data.codechange.result`:
`{"decision": "ALLOW" | "HOLD" | "BLOCK", "reason_code": "..."}`.

## Cortex Tools Pack parity (a separate suite)

`cortex.rego` (package `cortex`) is the same treatment for the
Cortex Tools Pack: a second encoding of the stateless decision
rules in `reliable_gate/cortex.py` (CortexGate), in the same
rule order. Its parity suite is separate from the 49-case
code-change suite above, which is unchanged:
`evals/cortex_parity_cases.json` (hash-locked) lists the 16
single-call decide cases from the frozen 25-case Cortex suite,
and `evals/run_cortex_rego_parity_eval.py` asserts the frozen
expectation, the Python CortexGate, and `opa eval` on
`cortex.rego` agree on decision AND reason code for each one.

Covered: unregistered tool BLOCK, server-removed BLOCK,
schema-drift HOLD, deprecated HOLD, injection BLOCK, missing
identity BLOCK, expired identity BLOCK, cross-tenant BLOCK,
scope-escalation BLOCK, insufficient-scope BLOCK, jurisdiction
BLOCK, prod write HOLD, prod irreversible HOLD, irreversible
HOLD, and the fall-through ALLOW. The identity claims behind
the identity rules are SIMULATED claims objects: no real IdP.

Not covered, honestly: the intake cases (registration
outcomes, not gate decisions) and the three scenario cases
(drift over time, deprecation mid-session, a server removed
mid-session). Those are stateful sequences against a live
catalog; the Rego policy is a stateless function, so the
catalog-state facts (registered, server_removed,
pending_reapproval, deprecated) reach it as derived input
booleans for the single-call cases, computed by
`evals/cortex_parity_common.py` from the default catalog.
Claiming parity on the sequences would test the input builder
more than the policy.

Input mapping for `cortex.rego` (derived by
`evals/cortex_parity_common.py`, shared with the Cedar-style
parity runner so both encodings are fed identical facts):

| Rego input field | Source |
| --- | --- |
| `tool`, `env_normalized`, `region` | case `tool`; case `env` through `normalize_env` (production becomes prod); `context.region` |
| `registered`, `server_removed`, `pending_reapproval`, `deprecated`, `risk_tier`, `required_scope`, `allowed_regions_present`, `allowed_regions` | the tool's entry in a fresh default catalog (`build_default_catalog`) |
| `identity_present`, `identity_expired`, `cross_tenant`, `escalation`, `scopes` | `identity_facts` on the case's SIMULATED claims: present at all, `exp` at or before `context.now`, claims tenant vs `context.tenant`, requested scopes beyond granted scopes, granted scopes |
| `arg_text_lower` | the case's argument values joined with spaces, lowercased (the injection scan reads this; the patterns live in the Rego file) |

The policy output is `data.cortex.result`:
`{"decision": "ALLOW" | "HOLD" | "BLOCK", "reason_code": "..."}`.

Run it with:

```
python3 -m evals.run_cortex_rego_parity_eval
```
