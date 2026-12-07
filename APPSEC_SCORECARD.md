# Reliable Gate: AppSec Pack Scorecard

What the AppSec Pack contains, what actually executed, and where
the evidence lives. Numbers below come from runs observed by the
author of this file; CI run ids are recorded in the last section.

## Components

| Component | Location | What executes |
| --- | --- | --- |
| Semgrep ruleset | `appsec/semgrep/rules.yml` | Pinned Semgrep 1.116.0 scans both fixture sets in CI; the runner asserts clean fixtures produce 0 findings and all 5 rules fire on the seeded-bad fixtures |
| CodeQL | `.github/workflows/codeql.yml` | CodeQL init, autobuild, and analyze for Python on push to main, pull requests, and a weekly schedule |
| Rego / OPA parity | `appsec/rego/codechange.rego`, `evals/rego_parity_cases.json` | OPA 1.9.0 evaluates the Rego policy for 49 frozen cases in CI; the runner asserts Python gate, Rego policy, and frozen expectation agree on decision and reason code |
| Terraform module | `appsec/terraform/` | Terraform 1.9.8 runs `init -backend=false`, `validate`, and `fmt -check` in CI. Never applied, no backend, no credentials |
| DORA snapshot | `evals/build_dora_snapshot.py`, `docs/dora-snapshot.json` | Generator reads this repo's git log and the Tests workflow's Actions history at generation time and bakes the four metrics into the demo snapshot |

## Semgrep results (local run and CI step)

- Clean fixtures (`appsec/semgrep/fixtures/clean/`): 0 findings,
  as required.
- Seeded-bad fixtures (`appsec/semgrep/fixtures/bad/`): all 5
  rules fired, 7 findings total.
  - `hardcoded-secret-material`: secrets_bad.py lines 5, 6, 7
    (all credential values in the fixture are fake examples)
  - `unsafe-deserialization-pickle`: deserialization_bad.py line 9
  - `unsafe-yaml-load`: deserialization_bad.py line 13
  - `tls-verification-disabled`: tls_and_eval_bad.py line 7
  - `eval-exec-on-input`: tls_and_eval_bad.py line 11

## Rego parity scope

- 49 of the 55 frozen code-change cases: every single-call case.
  Result: 49/49 agreement across Python gate, Rego policy, and
  frozen expectation, on both decision and reason code.
- Excluded: the 6 scenario cases. They are stateful hold, approve,
  and resume sequences that depend on the merge ledger and the
  hold store; the Rego policy is a stateless decision function,
  so duplicate-merge rules have no Rego counterpart in this
  pack. The full scope statement and the field-by-field input
  mapping are in `appsec/rego/README.md`.
- The runner fails loudly (exit 2) when no `opa` binary is
  available; it never silently skips.

## Terraform results

- `terraform init -backend=false`: succeeded (AWS provider
  hashicorp/aws, pinned with `~> 5.0`; lock file committed).
- `terraform validate`: "Success! The configuration is valid."
- `terraform fmt -check`: clean.
- No plan or apply is run anywhere. The module models the demo
  site's hosting (private S3 artefact bucket, versioning,
  encryption, TLS-only bucket policy); the live demo stays on
  GitHub Pages.

## DORA definitions and snapshot values

Snapshot generated 2026-12-07 from 15 commits and the 5 most
recent completed Tests runs on main at generation time (the
generator fetches up to 100). Definitions are recorded in the
snapshot itself and rendered next to the numbers on the demo
page.

- Deployment frequency: a deployment is a commit landing on
  main, because the Pages demo redeploys on push. 15 deployments
  in the observed window, 11.91 per week.
- Lead time: median 0.01 hours from a commit's author timestamp
  to the completion of the Tests CI run for that exact commit
  (matched by head SHA), over 5 matched runs. Commit to verified;
  this repo lands by direct push, so no pull request lead time
  exists to measure.
- Change failure rate: 0.2, that is 1 of 5 completed Tests runs
  on main concluded in failure.
- MTTR: median 0.02 hours from a failed run's completion to the
  next successful run's completion; 1 recovered failure, 0
  unrecovered.

## CI evidence

Recorded after the first push containing the pack; the runs below
are for the commit named in the table. A scorecard-only commit
may follow it; the final HEAD and its run ids are verified in
the delivery report for this work.

| Workflow | Commit | Run id | Conclusion |
| --- | --- | --- | --- |
| Tests (includes Semgrep assertions, Rego parity, Terraform job) | 992629a | 47875563804 | success |
| CodeQL | 992629a | 47875563974 | success |

Job detail for the Tests run: the `test` job passed every step,
including "Semgrep fixture assertions (AppSec Pack)" and
"Frozen Rego parity eval (49 cases, hash-guarded)"; the
`appsec-infra` job passed init, validate, and fmt -check.

## Honest limits

- Project-level tooling exercise on a mock surface: the Code
  Change Pack gates a fake MCP surface, and the AppSec Pack
  tools that mock. No production claim is made anywhere.
- The Semgrep ruleset is small and hand-written; it is evidence
  that a ruleset can be executed with fixture assertions in CI,
  not coverage of any real vulnerability class list.
- CodeQL analyses the Python codebase only. A JavaScript and
  TypeScript leg was not added: the repo's only JavaScript is
  inline demo rendering, and an untested extra leg would be
  decoration, not evidence.
- The DORA numbers describe a one-person demo repository with a
  short history (15 commits). They are computed honestly from
  the repo's own records and mean little beyond it.
