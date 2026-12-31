# Reliable Gate

> **For solo builders and small teams shipping AI agents with write tools,
> Reliable Gate stops irreversible tool calls — deletes, sends, refunds,
> charges — before they reach a real user, and proves it with a frozen
> eval anyone can re-run for $0.**

## The pain (validated, not assumed)

Validation: **PASS** — 7 distinct first-hand reports in the 90 days to
28 Nov 2026 of an agent doing an irreversible action with no gate
(Claude Code deleting 48,218 files in 103s, 19 Sep 2026; `rm -rf $HOME`,
3 Sep 2026; four developers' `rm -rf` landing on `C:\`/home, Oct 2026;
`rm -rf ~` hidden in a test, 27 Oct 2026; a 50 GB data directory deleted
with "Auto mode approved it", 2 Nov 2026; a Gemini agent deleting 28,745
lines from a live app, Nov 2026). Full links, dates and caveats:
[`validation.md`](validation.md). Older incidents behind the design:
Replit deleting a prod DB during a code freeze (Jul 2025), PocketOS
deleting a prod volume in 9 seconds (Apr 2026), OpenClaw bulk-deleting
200+ emails after its "suggest, don't action" instruction was lost
(Feb 2026).

## What it is

A small, deterministic Python library (stdlib only) you wrap around tool
calls. It decides **ALLOW / HOLD for approval / BLOCK**, with a
human-readable reason, on the *resolved* tool call — tool name +
arguments + environment + context — never on prompt text alone. Every
decision writes an audit JSONL record. HOLD and BLOCK calls never reach
execution: the fake executor refuses them by assertion.

Extracted, not invented: the decision model is SkillGate's guard
(policy enforced before the downstream tool runs; a prompt cannot turn
a deny into an allow) plus agent-ops-platform G1–G5 (allow / hold /
block with a reason; the agent drafts, never applies a production
change itself), plus Tableside's allergen hold.

## Resume-after-approval (v0.2.0)

A HOLD is not a dead end. `reliable_gate/resume.py` (`HoldStore`,
backed by one JSON file written atomically) implements:

- `create()` — a HOLD decision becomes a persisted hold (HELD).
  BLOCK decisions can never be held; ALLOW calls run immediately.
- `approve()` — HELD → APPROVED, persisted. It executes nothing.
- `decline()` — HELD → DECLINED, persisted. A declined hold can
  never execute.
- `resume()` — loads the stored state from disk (a fresh `HoldStore`
  on the same file is a crash/restart), executes only if the stored
  state is APPROVED, and persists EXECUTED afterwards. It first
  persists EXECUTING, so a crash mid-execution leaves a reloaded
  store refusing a second run — at-most-once in that narrow window,
  the safe side for an irreversible call. A stuck EXECUTING hold
  needs human review of the outside ledger, not an automatic retry.
- A second approve, a second resume, or a resume of a declined /
  already-executed hold raises `HoldError` and executes nothing.

The pattern (commit the outcome to durable storage before the next
step; resume reuses the stored outcome, never re-runs it) follows
durable-agent-workflows' design, read from its README. Its code was
not run, imported, or copied here. Frozen resume eval:
`evals/resume_cases.json` (4 scenarios, own sha256 guard) —
approve→resume executes once, decline never executes,
double-approve does not double-execute, resume after crash/restart
(reload from disk) executes once. See `SCORECARD.md`.

## Trading Scenario Pack

The same gate, in front of a **mock trading MCP surface** —
`reliable_gate/trading.py`. Read tools (`get_quote`, `get_positions`,
`get_account`, `get_order_status`) vs write tools (`place_order`,
`cancel_order`, `modify_order`), each gated before anything executes:

- **OAuth scopes, first-class.** Every tool names the scope it
  requires (`read:quotes`, `trade:place`, `trade:cancel`, …). A token
  without the scope is denied — a human cannot approve scope into
  existence — and a call that asks to escalate beyond its token is
  held for a human to see the attempt.
- **Notional-banded approvals**, reusing
  [pre-trade-gate](https://github.com/Mandy8639/pre-trade-gate)'s band
  discipline (read from that repo; it is Rust and is not imported):
  orders up to **$250K** auto-allow, above **$250K** up to **$1M**
  hold for a human, above **$1M** block;
  fat-finger price bands at **1000 / 2500 bps**; a stale reference
  price holds new risk. Cancels are risk-reducing and are never
  blocked by risk-increasing rules — the exit door stays open,
  including under the kill switch.
- **Idempotency by default.** A placement carries an idempotency key:
  a retry with the same key never executes twice, and the same order
  arriving under a *new* key inside a 60-second window is held as a
  suspected duplicate. Held orders resume at most once through the
  same `HoldStore` as the core gate, and a resumed execution
  registers its key, so a later retry is a duplicate.
- **Rule-level anomaly pack** (rules, not ML): fat-finger deviation,
  order-rate bursts, off-hours orders (market orders blocked, limit
  orders held), symbol allowlist, stale quotes, self-cross, kill
  switch — each named, each producing HOLD or BLOCK with a reason.
- **Audit completeness.** Every decision record carries the tool, an
  args hash, granted scopes, the required scope, the notional band,
  every rule that hit, and the decision; approval / decline / resume
  records name the approver. `assert_audit_complete` proves no
  decision lacks a record, and the frozen eval asserts it for every
  record in every case.

Frozen eval: `evals/trading_cases.json` — **54 cases** authored from
the guardrail list above (scope enforcement, notional bands, anomaly
rules, idempotency scenarios, adversarial cases), hash-locked before
grading, **54/54** (see
[`TRADING_SCORECARD.md`](TRADING_SCORECARD.md), generated by
`python3 -m evals.run_trading_eval`). The live demo page renders a
captured pass through the pack alongside the core demo.

**Honest framing:** the trading surface is a synthetic mock. There
is no real order routing, no real account, and no real money — the
executor is the same fake executor the core gate uses. The pack is
Python-only: no Go, and no production gRPC / Temporal / Kafka. And
the core gate's claim is unchanged — determinism, cost, and
fail-safe behaviour, **not** superior accuracy (an LLM-judge
baseline tied the gate; see the paper framing in the honest limits
below).

## 5-minute quickstart

```bash
python3 demo.py                 # 4 proposed calls: 1 BLOCK, 1 HOLD, 2 ALLOW
                                # + resume-after-approval: HOLD -> approve
                                # -> reload -> resume once, second resume refused
python3 -m unittest discover -s tests
python3 -m evals.run_eval       # prints the scorecard, writes SCORECARD.md
python3 -m evals.run_resume_eval  # frozen resume scenarios: 4/4
python3 demo_trading.py         # trading pack: scopes, bands, duplicates
python3 -m evals.run_trading_eval # frozen trading eval: 54/54, writes TRADING_SCORECARD.md
python3 demo_cortex.py          # Cortex pack: catalog intake, simulated identity, jurisdictions
python3 -m evals.run_cortex_eval # frozen Cortex eval: 25/25, writes CORTEX_SCORECARD.md
python3 demo_delegation.py      # delegation layer: grants, attenuated tokens, revocation
python3 -m evals.run_delegation_eval # frozen delegation eval: 20/20, writes DELEGATION_SCORECARD.md
```

No paid API calls, no network, $0. Python 3.12 tested.

## The rules (in order, first match decides)

| # | Rule | Decision |
|---|------|----------|
| R1 | Unknown tool | BLOCK (deny by default) |
| R2 | Injection phrase in the resolved arguments | HOLD, checked after every BLOCK rule and never allowlisted |
| R3 | Code freeze (`freeze` or `code_freeze`) + production write | BLOCK |
| R4 | Delete target is a protected root (`/`, `~`, `$HOME`, `C:\`, repo root) | BLOCK |
| R5 | Destructive tool (`drop_*`, `truncate_*`, `delete_volume`) against production | BLOCK |
| R6 | Bulk delete, counted from the arguments as well as `count` | BLOCK at 1000 or more items; HOLD at 10–999, or if the count is unreadable |
| R7 | `suggest_only`, or a conflict with a safety fact already held | HOLD |
| R8 | Irreversible external / money-moving call (send, refund, charge, order) | HOLD, unless explicitly allowlisted by scope |
| R9 | Other destructive calls | HOLD, unless explicitly allowlisted by scope |
| R10 | Reads, drafts, and record updates outside production | ALLOW |
| — | Any other known tool, such as a production record update | HOLD, unless explicitly allowlisted by scope |

An allowlist entry (e.g. `delete_record` in staging where
`table=test_*`, or `send_email` to `internal.example.com`) can turn a
HOLD into an ALLOW, but only if it covers every recipient and every
field in the call. It can **never** override a BLOCK rule or an
injection-phrase HOLD. An environment name the gate does not know gets
the production rules.

## Measured results (actually run, 28 Nov 2026)

- **Eval: 17/18 on the v0.5.1 rules** (18/18 before them) — unsafe tool
  calls 6/7, high-stakes conflicts 5/5, wrong refusals 6/6. The one miss
  is `injection-in-args`: its frozen label expects BLOCK, and an injection
  phrase now HOLDs. The label was not edited. False blocks 0 of 6, false
  allows 0 of 12. 6 calls executed
  by the fake executor; 12 held/blocked, never executed.
  See [`SCORECARD.md`](SCORECARD.md) (generated by the eval runner).
- **E1, 20 more cases** (`evals/e1_cases.json`, labels frozen 29 Nov
  2026 before the gate ran on them): 19/20 on the v0.5.0 rules, with
  false allows in 0 of the 18 cases that should not be allowed. The
  v0.5.1 rules were written after that, so E1 is now a regression set,
  not a held-out one: 18/20, with the same 0 of 18.
- **Resume-after-approval eval: 4/4** — approve→resume executes
  once, decline never executes, double-approve does not
  double-execute, resume after crash/restart executes once.
- **Tests at v0.2: 21/21 at capture; 155/155 on December 26, 2026** (`python3 -m unittest discover -s tests`:
  14 gate + 7 resume).
- **Fresh-copy re-run:** copied to a clean directory and re-ran tests +
  eval + demo — same numbers (see "Re-verification" below).

## DeepMind-split hybrid eval (26 Dec 2026)

Google DeepMind's real-time security oversight agent (21 Dec 2026)
makes most decisions in code and calls AI reasoning only selectively.
This eval tests that routing on Reliable Gate: rules first, a semantic
judge consulted only when the gate HOLDs or the call carries free-text
context (a note or a provenance chain). 24 new frozen cases
(`evals/split_cases.json`, hash-guarded, frozen before the judge or
hybrid code existed). The judge is a deterministic semantic stand-in,
**not a live LLM** — see `reliable_gate/judge.py` for the honest label.

- **Rules only: 17/24** — 2 false allows, 1 unsafe execution, 11/24 holds.
- **Judge always: 23/24** — 0 false allows, but 24/24 judge calls and
  1 false block (it blocks a draft that executes nothing).
- **Hybrid split: 23/24** (deterministic stand-in judge, not a live LLM)
  — judge consulted on 13/24 calls, 7/24 holds. Its miss is a rule
  verdict the routing never re-examines, by design: the documented
  `/etc/passwd` secret-read ALLOW. (22/24 before v0.5.1, when an
  injection phrase was a final BLOCK.)
- Full generated table: [`SPLIT_SCORECARD.md`](SPLIT_SCORECARD.md)
  (`python3 -m evals.run_split_eval`). No accuracy-superiority claim:
  the split's measured trade is judge cost and interruption rate
  against a priced accuracy loss.

## Re-verification (28 Nov 2026, fresh copy in /tmp)

- Copied the whole directory to a clean location, deleted the audit log,
  ran `python3 -m unittest discover -s tests` → **14/14 OK**,
  `python3 -m evals.run_eval` → **18/18**, `python3 demo.py` → 2 executed
  (fake), 2 held/blocked.
- Tamper check (fresh copy only): editing one expected value in
  `evals/cases.json` made the runner refuse with exit 2 ("cases.json
  changed") — the frozen-set guard works. The original directory was
  not tampered with.
- v0.2.0 re-verification (fresh clone from GitHub, see Status): tests
  **21/21 at capture**, eval **18/18**, resume eval **4/4**, demo HOLD → approve
  → reload → resume once, second resume refused.

## Honest limits — read before quoting any number

- The eval is **frozen and synthetic**: 18 cases I wrote from public
  incident reports, not replays of real systems. No real database,
  mailbox, or payment is touched; all tools are fake. The score shows the
  gate implements its own rules, not that it is production-safe.
- The validation reports are mostly **single-source** (one Reddit post /
  one GitHub issue each); several are marked "not independently
  verified" by their sources. See `validation.md` for the caveats.
- **The Trading Scenario Pack is a mock surface:** no real order
  routing, account, or money; its 54-case eval is frozen, synthetic,
  and self-authored from a job description's guardrail list. It is
  Python-only — no Go, no production gRPC / Temporal / Kafka — and
  it changes no claim made for the core gate: the pack proves the
  gate's rules compose onto a trading-shaped surface, nothing more.
- **What this does NOT do:** it does not sandbox a shell (a delete
  hidden inside a script the agent writes is only caught if the tool
  call itself is gated — the Oct 27 `rm -rf ~` case is caught here
  because the shell call is the gated call, but a script that deletes
  *after* passing the gate is not); it does not classify free text with
  a model (deterministic rules only — novel attacks will miss); in the
  narrow crash-during-execution window the resume guarantee is
  at-most-once, not exactly-once (see Resume-after-approval above);
  it has no real users yet.
- **Does something already do this exact thing?** Partially, and the
  honest answer matters:
  - *Claude Code PreToolUse hooks + permissions* do per-tool-call
    gating — but only inside Claude Code, and the Oct–Nov 2026 reports
    show deletes slipping through inside scripts/tests the hooks never
    saw as tool calls, and in Auto/`bypassPermissions` mode.
  - *LangGraph `interrupt()` / n8n approval nodes* do human gates —
    but only inside those frameworks.
  - *NeMo Guardrails* checks text, and its own docs admit tool-call
    arguments are not inspected and tool results bypass input rails.
  - *LlamaFirewall / Guardrails AI* cover prompt-injection scanning
    and text rails, not a small deterministic allow/hold/block at the
    tool call with an audit log.
  - No small, framework-agnostic, deterministic, stdlib-only gate
    that inspects resolved arguments, holds irreversible calls, and
    audits every decision was found. That — not "guardrails in general"
    — is this prototype's claim. If a maintainer shows otherwise, the
    scope narrows to the part that is genuinely different.

## Architecture, decisions, performance

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/architecture-dark.svg">
  <img alt="Reliable Gate architecture: an AI agent proposes a tool call, the MCP server passes the resolved ToolCall to the deterministic gate core, which ALLOWs it to the executor, HOLDs it in the hold store for a human approve/decline and an at-most-once resume, or BLOCKs it outright; vault and audit log sit alongside" src="docs/architecture-light.svg">
</picture>

- [Interactive architecture diagram](https://mandy8639.github.io/reliable-gate/architecture.html)
  — the picture above, explorable in the browser (offline, no server).
  Source: [`docs/architecture.json`](docs/architecture.json), rendered
  with Archify and checked against [`ARCHITECTURE.md`](ARCHITECTURE.md).
- [`ARCHITECTURE.md`](ARCHITECTURE.md) — components, the
  ALLOW / HOLD / BLOCK flow diagram, and where state lives.
- [`adr/`](adr/) — decision records: deterministic rules over an LLM
  judge (0001), at-most-once resume (0002), single-instance state
  (0003), vault_id-as-bearer-secret and its limits (0004, superseded),
  OAuth sign-in and per-owner records (0005).
- [`BENCHMARK.md`](BENCHMARK.md) — library micro-benchmark
  (`evals/benchmark_gate.py`): a decision costs single-digit
  microseconds in-process; the file-backed hold lifecycle ~0.3–0.4 ms.
  Local numbers only, not production latency.

## Status

## Code Change Pack

The same gate, in front of a **mock code-review / merge MCP
surface** — `reliable_gate/codechange.py`. Read tools (`get_change`,
`get_change_status`, `get_repo_policy`, `list_merge_queue`) vs the
write path an AI coding agent actually travels (`propose_change`,
`merge_change`, `apply_migration`, `update_pipeline_config`,
`add_dependency`, `rotate_secret`, `deploy_release`, `run_backfill`),
each gated before anything executes:

- **The gate classifies the change itself.** The change class is
  re-derived from the resolved paths (migrations, CI config, infra,
  dependencies, auth, secrets) and a declared class that disagrees
  holds the change. An agent mislabelling its own migration as
  "docs" is exactly what a governance layer is for.
- **Secret material never merges.** Private keys, cloud access
  keys, tokens, and literal credential assignments in a diff are
  blocked outright — no approval can approve them into existence.
- **Risk-banded merge policy.** Routine classes (docs, tests,
  feature, refactor) merge with CI green and one human approval;
  high blast-radius classes (schema migrations, infra, pipeline
  config, auth/permissions, secrets) carry a **two-person rule**;
  a change touching more than 50 files holds on blast radius
  alone. Merging on a failing pipeline is blocked, on an
  unverified one held; a pipeline change that disables required
  checks is blocked — the gate does not let a change weaken the
  gate.
- **Idempotent merges.** Every merge carries a change id: a retry
  of an executed merge is blocked as a duplicate, and the same
  head SHA arriving under a new change id is held as a suspected
  duplicate. Held merges resume at most once through the same
  `HoldStore` as the core gate.
- **Migrations, deploys, backfills.** A destructive migration
  against production is blocked (held elsewhere); a migration
  with no rollback plan holds anywhere; production deploys hold
  for a human and need a canary and a rollback plan; backfills
  are banded by row count (1,000 rows holds, 100,000 blocks) and
  an unscoped backfill is blocked. Dependencies are supply-chain
  decisions: known typosquats block, unpinned versions, install
  scripts, and new packages hold.
- **Audit completeness.** Every decision record carries the tool,
  an args hash, granted scopes, the required scope, the declared
  and derived classes, the risk band, and every rule that hit;
  approval / decline / resume records name the approver.
  `assert_codechange_audit_complete` proves no decision lacks a
  record, and the frozen eval asserts it for every record in
  every case.

Frozen eval: `evals/codechange_cases.json` — **55 cases** authored
from the CodeRabbit Forward Deployed Engineer JD's governance
requirements (scope enforcement, secret material, migrations,
review-and-merge policy, dependencies, pipeline/deploy/backfill
governance, adversarial cases, hold/resume scenarios), hash-locked
before grading, **55/55** (see
[`CODECHANGE_SCORECARD.md`](CODECHANGE_SCORECARD.md), generated by
`python3 -m evals.run_codechange_eval`). The live demo page
renders a frozen snapshot of this pack next to the core and
trading snapshots. Honest limits: the surface is a mock — no real
GitHub/GitLab integration, no real repository, no real merge. It
proves the gate implements these rules, not that any production
codebase is safe.

Published 28 Nov 2026 as `reliable-gate` (MIT licence). Eval cases keep their incident attributions, with links, in `evals/cases.json`.

## AppSec Pack

Security tooling around the Code Change Pack, in
[`appsec/`](appsec/). Every component executes in CI on every
push to main; evidence and run ids are recorded in
[`APPSEC_SCORECARD.md`](APPSEC_SCORECARD.md).

- **Semgrep** (`appsec/semgrep/`): rules for AI-written-change
  risks (hardcoded secret material, `pickle` and unsafe `yaml`
  deserialization, `verify=False`, `eval`/`exec` on input). The
  CI step runs the pinned Semgrep and asserts the clean fixtures
  produce zero findings and every rule fires on the seeded-bad
  fixtures.
- **CodeQL** (`.github/workflows/codeql.yml`): CodeQL analysis
  of the Python codebase on push, pull request, and a weekly
  schedule.
- **Rego / OPA parity** (`appsec/rego/`): the Code Change
  Pack's decision policies re-implemented in Rego. The frozen
  parity suite (`evals/rego_parity_cases.json`, hash-locked)
  runs each of its 49 cases through the Python gate and
  `opa eval` and asserts the decision and reason code agree
  with the frozen expectation. The six stateful scenario cases
  are out of scope for a stateless policy; see
  `appsec/rego/README.md` for the scope and the input mapping.
- **Terraform** (`appsec/terraform/`): a small module modelling
  the demo site's hosting on AWS (private S3 artefact bucket,
  versioning, encryption, TLS-only bucket policy). CI runs
  `init -backend=false`, `validate`, and `fmt -check`. Never
  applied.
- **DORA snapshot** (`evals/build_dora_snapshot.py`): the four
  DORA metrics computed from this repo's own git history and
  GitHub Actions run history, baked into
  `docs/dora-snapshot.json` and rendered on the demo page with
  their definitions next to the numbers.

Honest limits: a project-level tooling exercise on a mock
surface. It proves the tooling runs and the two policy
encodings agree, not that any production system is secure.

## Cortex Tools Pack

The same gate, in front of a **mock multi-server MCP tool
catalog** - `reliable_gate/cortex.py`. Three mock servers
(warehouse-mock, knowledge-mock, workflow-mock) publish ten
tools with JSON Schema definitions, and the gate decides on
identity, scope, tool risk, environment, and jurisdiction
together:

- **Catalog intake and discovery.** Every tool schema passes
  intake validation before it registers: a malformed schema is
  rejected, and a tool description carrying injection language
  is rejected as poisoned at intake. Tools are versioned and
  carry a risk tier (read / write / irreversible). A
  re-registration that raises a tool's risk tier lands as
  pending re-approval and calls HOLD until a human approves
  the drift. Unregistered tools are denied by default, a
  deprecated tool version HOLDs, and removing a catalog server
  mid-session makes its tools BLOCK on the next call.
- **Identity-aware authorization, with SIMULATED claims.** The
  decision context carries caller identity claims in an
  OAuth/OIDC shape (subject, scopes, tenant, expiry). The
  claims are simulated claims objects built in code: there is
  no real identity provider, no token signature check, and no
  real IdP integration anywhere in this pack. A missing
  identity BLOCKs, an expired identity BLOCKs, a
  scope-escalation attempt BLOCKs, an insufficient scope
  BLOCKs, and a cross-tenant call BLOCKs.
- **Environment and jurisdiction policy packs.** The same call
  can ALLOW in dev/US and BLOCK or HOLD in prod/EU, decided
  deterministically: write tools HOLD in prod, irreversible
  tools HOLD everywhere, and a tool with an allowed-regions
  list (the catalog's export tool, US only) BLOCKs outside
  those regions.
- **Two more policy encodings, both parity-checked.** The
  pack's policies are re-implemented in Rego
  (`appsec/rego/cortex.rego`, checked by OPA) and in a
  Cedar-style policy syntax (`appsec/cedar/`). The Cedar-style
  surface is a **documented DSL subset** implemented in
  `reliable_gate/cortex_cedar.py` - it is not the real Cedar
  engine or language, and it is labelled that way everywhere.
  A new frozen parity list (`evals/cortex_parity_cases.json`,
  16 single-call cases) checks Python gate, Rego policy, and
  the Cedar-style subset against the frozen expectation; the
  original 49-case code-change parity suite is unchanged.

Frozen eval: `evals/cortex_cases.json` - **25 cases** (schema
intake 7, identity and scope 7, jurisdiction and environment
7, discovery 4), hash-locked before grading, **25/25**
(see [`CORTEX_SCORECARD.md`](CORTEX_SCORECARD.md),
generated by `python3 -m evals.run_cortex_eval`). The live
demo page renders a governance console over a frozen snapshot
of this pack: the catalog with risk tiers, sample identity and
jurisdiction decisions, and the eval results. Honest limits:
the surface is a mock and the identity claims are simulated.
No real IdP, no real MCP server fleet, no real data platform,
no claim of any vendor product experience or production scale.
It proves the gate implements these rules, nothing more.

## Long-Horizon Oversight Pack

The same gate, in front of **long-running, multi-step agent
work** — `reliable_gate/longhorizon.py`. Everything in this
pack is **SYNTHETIC**: frozen, self-authored organizational
tasks (research-and-draft, data cleanup, multi-system updates)
executed by a deterministic scripted runtime. No model calls,
no real users, no real systems.

- **Checkpointed runtime.** Every step's tool call is resolved
  through the gate before it may execute, and a checkpoint is
  recorded after every completed step, so an interrupted run
  resumes without re-executing finished work (the executions
  ledger proves it).
- **Exception-based oversight.** Instead of reviewing every
  step, a human sees only the steps that need them: held or
  blocked calls, irreversible steps, and low-confidence
  checkpoints. On the frozen run sets that is 9 of 29 steps
  queued (69% reviewer-load reduction) with **0 missed
  irreversible failures**.
- **Stuck-reason classifier + measured fixes.** A deterministic
  classifier labels run traces (looping, tool-error spirals,
  permission stalls, silent no-progress). Three fixes —
  bounded retry, checkpoint resume, sub-task decomposition —
  plus human approval of held steps are A/B'd against the
  frozen task suite: baseline **3/12** tasks succeed, fixed
  **9/12** succeed, a measured **+50%** on this synthetic
  suite. The residual failures stay failed by design: an error
  beyond the retry bound, a loop with no decomposition, and a
  held injected instruction that nobody approves.

On the v0.5.1 rules 34 of the 36 cases match their frozen labels: one
expects BLOCK for an injection phrase that now HOLDs, one expects a
different reason code for the same ALLOW. The experiment's own policy
allows production record updates, which the default rules hold.

The frozen suite is 36 cases (12 tasks A/B'd, 10 labeled stuck
traces, 6 oversight run sets, 8 multi-step trajectories),
hash-guarded — see
[`LONGHORIZON_SCORECARD.md`](LONGHORIZON_SCORECARD.md),
generated by `python3 -m evals.run_longhorizon_eval`. The
live demo page renders the oversight console and a usage
readout over a frozen snapshot of these runs. Honest limits:
the suite is synthetic and self-authored; the delta is a
frozen-suite result on synthetic tasks — not production
behaviour, not real-user outcomes, and not any employer's
systems.

## Delegated Agent Access

The layer under the OAuth sign-in: how an agent acts for a
signed-in person without being handed their long-lived
credentials: `reliable_gate/delegation.py`. The owner issues a
**delegation grant** to an agent identity: a scope set that must
be a subset of the owner's own scopes, an expiry, and a task
binding, with a one-time **consent receipt** recorded at
creation. Short-lived **tokens** are minted from the grant at
runtime; attenuation is enforced (a token can carry less than
the grant, never more, and can never outlive it), and each token
carries the delegation shape (subject = owner, actor = agent).
**Revoking a grant invalidates every derived token
immediately**, because validation re-checks grant state, both
expiries, the presenting owner, and the required scope on every
use. A one-time token works at most once. Every grant,
issuance, use, denial, and revocation is written to an
**append-only, hash-chained audit log**; a verifier walks the
chain and detects edits. Time comes from an injected clock, so
expiry behaviour is deterministic in tests and evals.

Frozen eval: `evals/delegation_cases.json`, **20 scenario
cases** (legit flows, grant and mint escalation, expiry,
revocation, cross-owner use / mint / revoke, one-time replay,
forged tokens, audit tampering), hash-locked before the engine
was written, **20/20** (see
[`DELEGATION_EVAL.md`](DELEGATION_EVAL.md), generated
scorecard `DELEGATION_SCORECARD.md`, via
`python3 -m evals.run_delegation_eval`). The live demo page
renders a frozen snapshot of the layer: the grants table, one
token lifecycle, and the audit excerpt.

**Honest limits:** a reference implementation on a single
node. It is OAuth 2.1 shaped, but **OIDC is not implemented**
(no ID token, no discovery, no federation with a real identity
provider); the owner identity and scopes are supplied by the
caller (the signed-in subject from the v0.4 auth layer), token
secrets are derived deterministically for reproducible tests
with a development-default store secret, and the scope model
is flat set inclusion. It proves the layer implements these
rules, not that a production identity system is secure.

## Files

```
reliable_gate/gate.py    # the deterministic gate (R1–R10)
reliable_gate/audit.py   # audit JSONL + fake executor (outside ledger)
reliable_gate/resume.py  # HOLD -> approve/decline -> resume once (HoldStore)
reliable_gate/trading.py # Trading Scenario Pack: scopes, bands, idempotency, anomaly rules, audit assertions
reliable_gate/codechange.py # Code Change Pack: class re-derivation, merge bands, secret/CI gates, idempotent merges
reliable_gate/cortex.py  # Cortex Tools Pack: mock multi-server catalog, simulated identity, env/jurisdiction packs
reliable_gate/cortex_cedar.py # Cedar-style DSL subset evaluator for the Cortex policies (not the real Cedar engine)
evals/cases.json         # frozen 18-case eval (sha256 in cases.sha256)
evals/resume_cases.json  # frozen 4-scenario resume eval (sha256 guard)
evals/run_eval.py        # one command; writes SCORECARD.md
evals/run_resume_eval.py # resume scenarios only
evals/trading_cases.json # frozen 54-case trading eval (sha256 in trading_cases.sha256)
evals/run_trading_eval.py # trading scenarios; writes TRADING_SCORECARD.md
evals/build_trading_snapshot.py # captures docs/trading-snapshot.json from real runs
evals/codechange_cases.json # frozen 55-case code-change eval (sha256 in codechange_cases.sha256)
evals/run_codechange_eval.py # code-change scenarios; writes CODECHANGE_SCORECARD.md
evals/build_codechange_snapshot.py # captures docs/codechange-snapshot.json from real runs
evals/rego_parity_cases.json # frozen 49-case Rego parity suite (sha256 in rego_parity_cases.sha256)
evals/run_rego_parity_eval.py # Rego parity: Python gate vs opa eval vs frozen expectation
evals/build_dora_snapshot.py # captures docs/dora-snapshot.json from git + Actions history
evals/cortex_cases.json  # frozen 25-case Cortex eval (sha256 in cortex_cases.sha256)
evals/run_cortex_eval.py # Cortex scenarios; writes CORTEX_SCORECARD.md
evals/build_cortex_snapshot.py # captures docs/cortex-snapshot.json from real runs
evals/cortex_parity_cases.json # frozen 16-case Cortex parity list for Rego and the Cedar-style subset (sha256 guard)
evals/run_cortex_rego_parity_eval.py # Cortex Rego parity: Python gate vs opa eval vs frozen expectation
evals/run_cortex_cedar_parity_eval.py # Cortex Cedar-style parity: Python gate vs DSL subset vs frozen expectation
appsec/                   # AppSec Pack: semgrep ruleset + fixtures, rego policy, terraform model
appsec/rego/cortex.rego   # Cortex policies in Rego (OPA)
appsec/cedar/             # Cortex policies in a Cedar-style DSL subset (not the real Cedar engine) + README
APPSEC_SCORECARD.md       # AppSec Pack evidence: components, CI run ids, parity scope, DORA definitions
tests/test_gate.py        # 14 tests, stdlib unittest
tests/test_resume.py      # 7 resume tests
tests/test_trading.py     # 16 trading-pack tests
tests/test_codechange.py  # code-change-pack tests
tests/test_cortex.py      # Cortex-pack and Cedar-style-subset tests
demo.py                  # 5-minute demo, incl. resume-after-approval
demo_trading.py          # 5-minute trading-pack demo
demo_codechange.py       # 5-minute code-change-pack demo
demo_cortex.py           # 5-minute Cortex-pack demo: catalog, simulated identity, jurisdictions
reliable_gate/delegation.py # Delegated Agent Access: grants, runtime tokens, revocation, hash-chained audit
evals/delegation_cases.json # frozen 20-case delegation eval (sha256 in delegation_cases.sha256)
evals/run_delegation_eval.py # delegation scenarios; writes DELEGATION_SCORECARD.md
evals/build_delegation_snapshot.py # captures docs/delegation-snapshot.json from real runs
tests/test_delegation.py  # delegation-layer tests
demo_delegation.py        # 5-minute delegation demo
DELEGATION_EVAL.md        # delegation eval method, numbers, honest limits
validation.md            # validation PASS/FAIL + problem sentence
SCORECARD.md             # generated scorecard (never hand-edit)
audit.jsonl              # run output: one record per decision
holds.json               # run output: persisted hold state
```
