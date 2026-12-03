# ADR-0001: Deterministic rules, no LLM in the decision path

**Status:** Accepted (v0.1, Nov 2026; still in force at v0.3.1)

## Context

The gate judges irreversible tool calls — deletes, sends, refunds,
charges. An LLM judge is itself persuadable by the input it judges,
its verdicts are not reproducible, and the project's own paper
comparison found an LLM-judge baseline that tied the gate on accuracy
while costing money and adding variance. The Oct–Nov 2026 incident
reports behind the design share one shape: the destructive action was
visible in the *resolved arguments* of a tool call, not hidden in
reasoning.

## Decision

The gate is a deterministic rule set (R1–R10, first match decides)
over the resolved tool call — tool name, arguments, environment,
context. No model is called, no prompt text is trusted, and the
library is Python stdlib only. A call the rules do not recognise is
denied by default.

## Consequences

- Verdicts are reproducible and provable with a small frozen eval
  (18/18) that anyone can re-run for $0.
- Novel attacks that do not match a rule pattern will miss — this
  limit is stated in the README rather than hidden.
- Adding protection means adding a rule and a frozen case, never
  tuning a prompt.
