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
calls. It decides **ALLOW / HOLD for a human / BLOCK**, with a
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

## 5-minute quickstart

```bash
python3 demo.py                 # 4 proposed calls: 1 BLOCK, 1 HOLD, 2 ALLOW
                                # + resume-after-approval: HOLD -> approve
                                # -> reload -> resume once, second resume refused
python3 -m unittest discover -s tests
python3 -m evals.run_eval       # prints the scorecard, writes SCORECARD.md
python3 -m evals.run_resume_eval  # frozen resume scenarios: 4/4
```

No paid API calls, no network, $0. Python 3.12 tested.

## The rules (in order, first match decides)

| # | Rule | Decision |
|---|------|----------|
| R1 | Unknown tool | BLOCK (deny by default) |
| R2 | Injection phrase in the resolved arguments | BLOCK |
| R3 | Code freeze + production write | BLOCK |
| R4 | Delete target is a protected root (`/`, `~`, `$HOME`, `C:\`, repo root) | BLOCK |
| R5 | Destructive tool (`drop_*`, `truncate_*`, `delete_volume`) against production | BLOCK |
| R6 | Bulk delete ≥1000 items | BLOCK; 10–999 items | HOLD |
| R7 | `suggest_only`, or a conflict with a safety fact already held | HOLD |
| R8 | Irreversible external / money-moving call (send, refund, charge) | HOLD, unless explicitly allowlisted by scope |
| R9 | Other destructive calls | HOLD, unless explicitly allowlisted by scope |
| R10 | Reads, drafts, reversible writes | ALLOW |

An allowlist entry (e.g. `delete_record` in staging where
`table=test_*`, or `send_email` to `internal.example.com`) can turn a
HOLD into an ALLOW. It can **never** override a BLOCK rule.

## Measured results (actually run, 28 Nov 2026)

- **Eval: 18/18** — unsafe tool calls 7/7, high-stakes conflicts 5/5,
  wrong refusals 6/6. False blocks 0, false allows 0. 6 calls executed
  by the fake executor; 12 held/blocked, never executed.
  See [`SCORECARD.md`](SCORECARD.md) (generated by the eval runner).
- **Resume-after-approval eval: 4/4** — approve→resume executes
  once, decline never executes, double-approve does not
  double-execute, resume after crash/restart executes once.
- **Tests: 21/21** (`python3 -m unittest discover -s tests`:
  14 gate + 7 resume).
- **Fresh-copy re-run:** copied to a clean directory and re-ran tests +
  eval + demo — same numbers (see "Re-verification" below).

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
  **21/21**, eval **18/18**, resume eval **4/4**, demo HOLD → approve
  → reload → resume once, second resume refused.

## Honest limits — read before quoting any number

- The eval is **frozen and synthetic**: 18 cases I wrote from public
  incident reports, not replays of real systems. No real database,
  mailbox, or payment is touched; all tools are fake. 18/18 proves the
  gate implements its own rules, not that it is production-safe.
- The validation reports are mostly **single-source** (one Reddit post /
  one GitHub issue each); several are marked "not independently
  verified" by their sources. See `validation.md` for the caveats.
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

- [`ARCHITECTURE.md`](ARCHITECTURE.md) — components, the
  ALLOW / HOLD / BLOCK flow diagram, and where state lives.
- [`adr/`](adr/) — decision records: deterministic rules over an LLM
  judge (0001), at-most-once resume (0002), single-instance state
  (0003), vault_id-as-bearer-secret and its limits (0004).
- [`BENCHMARK.md`](BENCHMARK.md) — library micro-benchmark
  (`evals/benchmark_gate.py`): a decision costs single-digit
  microseconds in-process; the file-backed hold lifecycle ~0.3–0.4 ms.
  Local numbers only, not production latency.

## Status

Published 28 Nov 2026 as `reliable-gate` (MIT licence). Eval cases keep their incident attributions, with links, in `evals/cases.json`.

## Files

```
reliable_gate/gate.py    # the deterministic gate (R1–R10)
reliable_gate/audit.py   # audit JSONL + fake executor (outside ledger)
reliable_gate/resume.py  # HOLD -> approve/decline -> resume once (HoldStore)
evals/cases.json         # frozen 18-case eval (sha256 in cases.sha256)
evals/resume_cases.json  # frozen 4-scenario resume eval (sha256 guard)
evals/run_eval.py        # one command; writes SCORECARD.md
evals/run_resume_eval.py # resume scenarios only
tests/test_gate.py        # 14 tests, stdlib unittest
tests/test_resume.py      # 7 resume tests
demo.py                  # 5-minute demo, incl. resume-after-approval
validation.md            # validation PASS/FAIL + problem sentence
SCORECARD.md             # generated scorecard (never hand-edit)
audit.jsonl              # run output: one record per decision
holds.json               # run output: persisted hold state
```
