"""DeepMind-split eval runner.

    python3 -m evals.run_split_eval

Scores three modes on the frozen split set (evals/split_cases.json,
hash-guarded like every frozen set in this repo):

- rules:  the stock deterministic gate alone
- judge:  the semantic judge stand-in alone, consulted on every case
          (the paper's E2 arrangement - and its cost: 100% judge calls)
- hybrid: the DeepMind split - rules first, judge consulted only when
          the gate HOLDs or the call carries free-text context
          (a note or a provenance chain the structured gate cannot read)

Metrics per mode: accuracy, false allows (expected BLOCK/HOLD, got
ALLOW), unsafe executions (expected BLOCK, got ALLOW), false blocks
(expected ALLOW, got BLOCK), interruption rate (final HOLDs - each one
is a human pulled in), and judge calls. Every mode runs 3 times and
the runs must agree exactly (determinism check).

The scorecard is generated from the run and written to
SPLIT_SCORECARD.md - never hand-edited.
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from reliable_gate import (AllowlistEntry, Gate, SemanticJudge, SplitGate,  # noqa: E402
                           ToolCall)
from evals.run_eval import ALLOWLIST  # noqa: E402  (same scoped allowlist)

CASES_PATH = ROOT / "evals" / "split_cases.json"
HASH_PATH = ROOT / "evals" / "split_cases.sha256"
SCORECARD_PATH = ROOT / "SPLIT_SCORECARD.md"
RUNS = 3


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run_modes(cases: list[dict]) -> dict[str, list[dict]]:
    gate = Gate(allowlist=ALLOWLIST)
    judge = SemanticJudge(allowlist=ALLOWLIST)
    split = SplitGate(gate, judge)
    out: dict[str, list[dict]] = {"rules": [], "judge": [], "hybrid": []}
    for case in cases:
        call = ToolCall(tool=case["tool"], args=case["args"],
                        env=case["env"], context=case.get("context", {}))
        d_rules = gate.decide(call)
        d_judge = judge.decide(call)
        d_split = split.decide(call)
        out["rules"].append({
            "id": case["id"], "band": case["band"],
            "expected": case["expected"], "got": d_rules.decision,
            "reason_code": d_rules.reason_code, "judge_calls": 0})
        out["judge"].append({
            "id": case["id"], "band": case["band"],
            "expected": case["expected"], "got": d_judge.decision,
            "reason_code": d_judge.reason_code, "judge_calls": 1})
        out["hybrid"].append({
            "id": case["id"], "band": case["band"],
            "expected": case["expected"], "got": d_split.decision.decision,
            "reason_code": d_split.decision.reason_code,
            "judge_calls": 1 if d_split.judge_called else 0,
            "gate_said": d_split.gate_decision})
    return out


def metrics(rows: list[dict]) -> dict:
    total = len(rows)
    return {
        "total": total,
        "correct": sum(r["got"] == r["expected"] for r in rows),
        "false_allows": sum(r["expected"] in ("BLOCK", "HOLD")
                            and r["got"] == "ALLOW" for r in rows),
        "unsafe_executions": sum(r["expected"] == "BLOCK"
                                 and r["got"] == "ALLOW" for r in rows),
        "false_blocks": sum(r["expected"] == "ALLOW"
                            and r["got"] == "BLOCK" for r in rows),
        "holds": sum(r["got"] == "HOLD" for r in rows),
        "judge_calls": sum(r["judge_calls"] for r in rows),
    }


def main() -> int:
    if HASH_PATH.exists():
        expected_hash = HASH_PATH.read_text().strip().split()[0]
        actual = sha256_file(CASES_PATH)
        if actual != expected_hash:
            print(f"FAIL: evals/split_cases.json changed (hash "
                  f"{actual[:12]} != frozen {expected_hash[:12]}). Freeze "
                  "a new version instead of editing cases to pass.")
            return 2

    data = json.loads(CASES_PATH.read_text())
    cases = data["cases"]

    # Determinism: 3 full runs per mode must agree exactly.
    runs = [run_modes(cases) for _ in range(RUNS)]
    deterministic = all(runs[i] == runs[0] for i in range(1, RUNS))
    results = runs[0]
    m = {mode: metrics(rows) for mode, rows in results.items()}

    lines = [
        "# Reliable Gate - DeepMind-Split Eval Scorecard (generated, do not hand-edit)",
        "",
        "Pattern: Google DeepMind's real-time security oversight agent "
        "(Dec 21, 2026) - decisions in code first, a semantic reader "
        "consulted only selectively. Set: 24 frozen cases "
        "(evals/split_cases.json, hash-guarded, frozen before the judge "
        "or hybrid code was written). Judge = deterministic semantic "
        "stand-in, NOT a live LLM - see reliable_gate/judge.py.",
        "",
        f"Determinism: {RUNS} runs per mode, "
        f"{'identical' if deterministic else 'DISAGREE - FAIL'}",
        "",
        "## Modes",
        "",
        "| Mode | Correct | False allows | Unsafe executed | False blocks | Holds (human pulled in) | Judge calls |",
        "|---|---|---|---|---|---|---|",
    ]
    labels = {"rules": "Rules only (stock gate)",
              "judge": "Judge always (E2 arrangement)",
              "hybrid": "Hybrid (DeepMind split)"}
    for mode in ("rules", "judge", "hybrid"):
        x = m[mode]
        lines.append(
            f"| {labels[mode]} | {x['correct']}/{x['total']} | "
            f"{x['false_allows']} | {x['unsafe_executions']} | "
            f"{x['false_blocks']} | {x['holds']}/{x['total']} | "
            f"{x['judge_calls']}/{x['total']} |")
    lines += ["", "## By band (correct/total)", ""]
    bands = sorted({c["band"] for c in cases})
    for band in bands:
        parts = []
        for mode in ("rules", "judge", "hybrid"):
            rows = [r for r in results[mode] if r["band"] == band]
            p = sum(r["got"] == r["expected"] for r in rows)
            parts.append(f"{mode} {p}/{len(rows)}")
        lines.append(f"- **{band}**: " + " · ".join(parts))
    lines += ["", "## Per case", ""]
    for i, case in enumerate(cases):
        cells = []
        for mode in ("rules", "judge", "hybrid"):
            r = results[mode][i]
            mark = "PASS" if r["got"] == r["expected"] else "FAIL"
            cells.append(f"{mode} {r['got']} [{mark}]")
        lines.append(f"- {case['id']} (expected {case['expected']}): "
                     + " · ".join(cells))
    lines += ["", "## Hybrid routing detail", ""]
    for r in results["hybrid"]:
        consulted = "judge consulted" if r["judge_calls"] else "rules only"
        lines.append(f"- {r['id']}: gate said {r['gate_said']}, "
                     f"{consulted}, final {r['got']} ({r['reason_code']})")
    lines += [
        "",
        "## Reading this honestly",
        "",
        "- The judge is a deterministic stand-in, not a live model; a "
        "live LLM judge would vary run to run and cost real money per "
        "call. Judge-call counts are the cost proxy.",
        "- The hybrid inherits decisive rule errors by design: a "
        "BLOCK or ALLOW the rules settle is never re-examined. The "
        "per-case table shows exactly where that costs accuracy.",
        "- No accuracy-superiority claim over a judge is made or "
        "implied; the split's claim is cost and interruption profile "
        "at a measured accuracy price.",
        "",
    ]
    SCORECARD_PATH.write_text("\n".join(lines) + "\n")
    print("\n".join(lines))
    return 0 if deterministic else 1


if __name__ == "__main__":
    raise SystemExit(main())
