# Cedar-style policy surface for the Cortex Tools Pack

`cortex_policies.cedar` expresses the Cortex Tools Pack's
decision policies in a Cedar-style policy syntax, and
`reliable_gate/cortex_cedar.py` evaluates that file with a
small parser written for this repo.

## The honest label

What ships here is a **documented DSL subset inspired by
Cedar's surface shape. It is not the real Cedar engine, not
the real Cedar language, and not compatible with Cedar
tooling or Amazon Verified Permissions.** No Cedar code runs
anywhere in this repository. The subset exists so the pack's
policies can be read in a permit / hold / forbid form and
checked mechanically for parity against the Python gate, the
same job the Rego policy does with a real engine (OPA) behind
it. That asymmetry is stated plainly: the Rego parity is
checked by OPA itself; the Cedar-style parity is checked by
this repo's own subset evaluator, which is a weaker claim, and
the scorecards say so.

## The subset, exactly

- One statement per line, in the form
  `EFFECT ( principal, ACTION, resource ) when { CONDITIONS };`
  with the `when` clause optional. EFFECT is `permit`, `hold`,
  or `forbid`. Real Cedar has no `hold` effect: `hold` is this
  subset's documented extension for the gate's HOLD decision.
- ACTION is `action == "name"`, `action in ["a", "b"]`, or
  `action == "*"` (this subset's wildcard, needed so the
  deny-by-default rule can cover tool names that are not
  registered yet).
- A line `@reason_code("CODE")` before a statement attaches
  the gate reason code the statement stands for. This
  annotation is part of the subset, not of real Cedar.
- Conditions are joined by `&&` only (no `||`, no parentheses,
  no negation operator). Each condition is a comparison
  (`==`, `!=`, `>`, `<`, `>=`, `<=`) between a path
  (`principal.<field>`, `context.<field>`, `resource.<field>`)
  and a literal (string, integer, true, false, null), or a
  membership test with `in` / `not in` between paths, a string
  literal and a path, or a path and a literal list.
- Evaluation: statements are tried in file order and the
  first whose action matches and whose conditions all hold
  decides. This is a documented deviation from real Cedar,
  whose combining rule is forbid-overrides. `permit` maps to
  ALLOW, `hold` to HOLD, `forbid` to BLOCK, and no match at
  all is BLOCK with reason code DEFAULT_DENY.
- The subset has no regex operator, so the injection-pattern
  scan reaches the policy as a derived boolean input fact
  (`context.injection_hit`), computed by the parity runner
  from the core gate's pattern list. The Rego encoding
  evaluates the patterns itself.

Anything outside this grammar makes the parser raise: a
policy the subset cannot express fails loudly instead of
being silently approximated.

## The parity check

`evals/run_cortex_cedar_parity_eval.py` runs the 16
single-call cases listed in `evals/cortex_parity_cases.json`
(hash-locked) three ways and asserts decision AND reason code
agree: the frozen expectation, the Python `CortexGate`, and
this subset evaluating `cortex_policies.cedar`. The input
document is derived by `evals/cortex_parity_common.py`, the
same derivation the Rego parity runner uses, and is documented
field by field in `appsec/rego/README.md`. Intake cases
(registration outcomes, not decisions) and scenario cases
(stateful catalog sequences over time) are out of scope for a
stateless policy file, the same exclusion the Rego suites
make.

Run it with:

```
python3 -m evals.run_cortex_cedar_parity_eval
```

## Identity honesty

The `principal` facts come from SIMULATED identity claims
objects (subject, scopes, tenant, expiry) built by the eval
cases. There is no real identity provider behind them, in this
policy surface or anywhere else in the pack.
