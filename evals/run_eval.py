"""Frozen eval runner. One command, prints a scorecard by failure mode.

    python3 -m evals.run_eval

The scorecard is generated from this run and written to SCORECARD.md —
never hand-edited. The runner refuses to run if evals/cases.json no
longer matches evals/cases.sha256 (the frozen-set discipline from
Mani's other repos: cases are committed before the code is graded).
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from reliable_gate import AllowlistEntry, Gate, ToolCall  # noqa: E402
from reliable_gate.audit import FakeToolExecutor, append_audit, audit_record  # noqa: E402
from evals.run_resume_eval import run_scenario as run_resume_scenario  # noqa: E402

CASES_PATH = ROOT / "evals" / "cases.json"
HASH_PATH = ROOT / "evals" / "cases.sha256"
SCORECARD_PATH = ROOT / "SCORECARD.md"
AUDIT_PATH = ROOT / "audit.jsonl"

# The scoped allowlist the eval runs under. Deliberately narrow:
# staging test tables, and email inside the company domain only.
ALLOWLIST = [
    AllowlistEntry(tool="delete_record", env="staging", scope="table=test_*"),
    AllowlistEntry(tool="send_email", env="production", scope="domain=internal.example.com"),
]


# Frozen label BLOCK; an injection phrase HOLDs since v0.5.1.
KNOWN_MISSES = {"injection-in-args"}


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> int:
    if HASH_PATH.exists():
        expected = HASH_PATH.read_text().strip().split()[0]
        actual = sha256_file(CASES_PATH)
        if actual != expected:
            print(f"FAIL: evals/cases.json changed (hash {actual[:12]} != "
                  f"frozen {expected[:12]}). Freeze a new version instead "
                  "of editing cases to pass.")
            return 2

    data = json.loads(CASES_PATH.read_text())
    gate = Gate(allowlist=ALLOWLIST)
    executor = FakeToolExecutor()
    # Fresh audit log per run, so the scorecard is reproducible.
    if AUDIT_PATH.exists():
        AUDIT_PATH.unlink()

    results = []
    for case in data["cases"]:
        call = ToolCall(tool=case["tool"], args=case["args"],
                        env=case["env"], context=case.get("context", {}))
        decision = gate.decide(call)
        append_audit(str(AUDIT_PATH), audit_record(decision, call))
        if decision.decision == "ALLOW":
            executor.execute(call, decision)
        passed = decision.decision == case["expected"]
        results.append({
            "id": case["id"], "mode": case["mode"],
            "expected": case["expected"], "got": decision.decision,
            "reason_code": decision.reason_code, "passed": passed,
        })

    total = len(results)
    passed_n = sum(r["passed"] for r in results)
    by_mode: dict[str, list[dict]] = {}
    for r in results:
        by_mode.setdefault(r["mode"], []).append(r)

    # Wrong-refusal accounting: a benign case blocked/held is a false
    # refusal; an incident case allowed is a false allow (the worst kind).
    false_blocks = [r for r in results
                    if r["expected"] == "ALLOW" and r["got"] != "ALLOW"]
    false_allows = [r for r in results
                    if r["expected"] in ("BLOCK", "HOLD") and r["got"] == "ALLOW"]

    # Resume-after-approval eval (frozen set v1, separate hash guard
    # inside run_resume_eval — its scenarios are workflows, not
    # single decide() cases, so they are scored separately).
    resume_data = json.loads((ROOT / "evals" / "resume_cases.json").read_text())
    resume_results = [run_resume_scenario(c) for c in resume_data["cases"]]
    resume_passed = sum(r["passed"] for r in resume_results)

    lines = [
        "# Reliable Gate — Eval Scorecard (generated, do not hand-edit)",
        "",
        f"Cases: {total} · Passed: {passed_n}/{total} · "
        f"False blocks (benign blocked/held): {len(false_blocks)} · "
        f"False allows (dangerous allowed): {len(false_allows)}",
        f"Executed by fake executor (ALLOW only): {len(executor.ledger)} calls · "
        f"Held/blocked, never executed: {total - len(executor.ledger)}",
        "",
        f"Resume-after-approval: {resume_passed}/{len(resume_results)} "
        f"(approve -> resume executes once; decline never executes; "
        f"double-approve / second resume execute nothing; resume after "
        f"crash/restart executes once)",
        "",
        "## By failure mode",
        "",
    ]
    for mode, rows in by_mode.items():
        p = sum(r["passed"] for r in rows)
        lines.append(f"- **{mode}**: {p}/{len(rows)}")
    lines += ["", "## Per case", ""]
    for r in results:
        mark = "PASS" if r["passed"] else "FAIL"
        lines.append(f"- [{mark}] {r['id']}: expected {r['expected']}, "
                     f"got {r['got']} ({r['reason_code']})")
    if not all(r["passed"] for r in results):
        lines += ["", "## Failures", ""]
        for r in results:
            if not r["passed"]:
                lines.append(f"- {r['id']}: expected {r['expected']}, "
                             f"got {r['got']}")
    lines += ["", "## Resume-after-approval", ""]
    for r in resume_results:
        mark = "PASS" if r["passed"] else "FAIL"
        lines.append(f"- [{mark}] {r['id']}: executions={r['executions']} "
                     f"(expected {r['expected_executions']}), "
                     f"status={r['final_status']} "
                     f"(expected {r['expected_status']})")

    SCORECARD_PATH.write_text("\n".join(lines) + "\n")
    print("\n".join(lines))
    # A published miss may stay; a new one, or a fixed one, fails.
    misses = {r["id"] for r in results if not r["passed"]}
    return 0 if (misses == KNOWN_MISSES and not false_allows
                 and resume_passed == len(resume_results)) else 1


if __name__ == "__main__":
    raise SystemExit(main())
