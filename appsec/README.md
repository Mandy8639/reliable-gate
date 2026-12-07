# AppSec Pack

Security tooling built around the Code Change Pack, the mock
code-review and merge surface in `reliable_gate/codechange.py`.
Each component executes in CI on every push to main; none of it
is config-only. Evidence, run ids, and honest limits live in
[`APPSEC_SCORECARD.md`](../APPSEC_SCORECARD.md) at the repo root.

## Components

- **Semgrep** (`semgrep/`): a ruleset for risks that show up in
  AI-written changes: hardcoded secret material, unsafe
  deserialization (`pickle.loads`, `yaml.load` without
  SafeLoader), TLS verification disabled (`verify=False`), and
  `eval` / `exec` on input. `run_semgrep_checks.py` runs the
  pinned Semgrep against the fixture sets and asserts the clean
  fixtures produce zero findings and every rule fires on the
  seeded-bad fixtures.
- **CodeQL** (`.github/workflows/codeql.yml`): GitHub's CodeQL
  analysis over the Python codebase on push, pull request, and a
  weekly schedule.
- **Rego / OPA parity** (`rego/`): the Code Change Pack's
  decision policies re-implemented in Rego. The frozen parity
  suite (`evals/rego_parity_cases.json`,
  `evals/run_rego_parity_eval.py`) checks Python gate, Rego
  policy, and frozen expectation against each other on 49 cases.
  Scope and the input mapping: `rego/README.md`.
- **Terraform** (`terraform/`): a small module modelling the
  demo site's hosting on AWS (private S3 artefact bucket,
  versioning, encryption, TLS-only bucket policy). CI runs
  `init -backend=false`, `validate`, and `fmt -check`. It is
  never applied.
- **DORA snapshot** (`../evals/build_dora_snapshot.py`): the
  four DORA metrics computed from this repo's own git history
  and GitHub Actions run history, baked into
  `../docs/dora-snapshot.json` and rendered on the demo page
  with their definitions next to the numbers.

## Honest limits

This is a project-level tooling exercise on a mock surface. The
Semgrep rules are a small hand-written set, not a substitute for
a maintained ruleset; the Rego parity covers the stateless
decision rules, not the stateful hold and resume scenarios; the
Terraform module is a validated model, never applied; the DORA
numbers describe a one-person demo repository. Nothing here is
evidence that a production system is secure.
