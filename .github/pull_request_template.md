<!--
  New to Reliable Gate? Start with the architecture:
  - Interactive diagram: https://mandy8639.github.io/reliable-gate/architecture.html
  - ARCHITECTURE.md: components, the ALLOW / HOLD / BLOCK flow, and where state lives
  The gate core is deterministic (rules R1-R10, no LLM in the decision
  path) and a BLOCK can never be overridden by an allowlist entry or a hold.
-->

## What changed

## Why

## Verification
- [ ] Tests / frozen evals run (gate 18 cases, resume 4 scenarios, or the suite this change touches)
- [ ] If this changes a component, a flow, or where state lives: `ARCHITECTURE.md` and `docs/architecture.json` updated to match
