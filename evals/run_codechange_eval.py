"""Frozen Code Change Pack eval runner.

    python3 -m evals.run_codechange_eval

Runs evals/codechange_cases.json against the CodeChangeGate /
CodeChangeExecutor: single-call cases (scopes, secret material,
migrations, review-and-merge policy, dependencies, pipeline and
deploy governance, adversarial) and multi-step scenarios
(idempotent merges, approval / resume, audit). Every case runs
against a fresh gate, a fresh HoldStore in a temp dir, and a fresh
fake executor — the executor ledger is counted from outside the
gate, so the gate never grades its own work.

Two suite-level assertions on top of the per-case verdicts:

- 0 false allows: no case whose expected decision is HOLD or BLOCK
  may come back ALLOW. That is the bar for the whole pack.
- Audit completeness: every audit record written during every case
  must pass reliable_gate.assert_codechange_audit_complete — no
  decision without a complete record, no resume without an approver.

The scorecard is generated from this run and written to
CODECHANGE_SCORECARD.md — never hand-edited. The runner refuses to
run if codechange_cases.json no longer matches
codechange_cases.sha256.
"""
from __future__ import annotations

import hashlib
import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from reliable_gate import HoldError, HoldStore, ToolCall  # noqa: E402
from reliable_gate.codechange import (  # noqa: E402
    CodeChangeExecutor, assert_codechange_audit_complete,
)

CASES_PATH = ROOT / "evals" / "codechange_cases.json"
HASH_PATH = ROOT / "evals" / "codechange_cases.sha256"
SCORECARD_PATH = ROOT / "CODECHANGE_SCORECARD.md"


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _fresh_executor(tmp: str) -> CodeChangeExecutor:
    return CodeChangeExecutor(
        hold_store=HoldStore(str(Path(tmp) / "holds.json")),
        audit_path=str(Path(tmp) / "audit.jsonl"))


def _submit(cx: CodeChangeExecutor, spec: dict) -> dict:
    call = ToolCall(tool=spec["tool"], args=spec["args"],
                    env=spec.get("env", "production"),
                    context=spec.get("context", {}))
    return cx.submit(call)


def run_decide_case(case: dict) -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        cx = _fresh_executor(tmp)
        out = _submit(cx, case)
        problems = assert_codechange_audit_complete(cx.audit_records)
        passed = (out["decision"] == case["expected"]
                  and out["reason_code"] == case["expected_reason"]
                  and not problems)
        return {"id": case["id"], "mode": case["mode"], "passed": passed,
                "expected": case["expected"], "got": out["decision"],
                "reason_code": out["reason_code"],
                "expected_reason": case["expected_reason"],
                "executions": len(cx.executor.ledger),
                "detail": "; ".join(problems)}


def run_scenario_case(case: dict) -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        cx = _fresh_executor(tmp)
        last_hold = None
        detail = ""
        passed = True
        for step in case["steps"]:
            if "submit" in step:
                out = _submit(cx, step["submit"])
                if out["hold_id"]:
                    last_hold = out["hold_id"]
                if (out["decision"] != step["expect"]
                        or out["reason_code"] != step["expect_reason"]):
                    passed = False
                    detail = (f"step expected {step['expect']}/"
                              f"{step['expect_reason']}, got "
                              f"{out['decision']}/{out['reason_code']}")
                    break
            elif "approve" in step or "decline" in step \
                    or "resume" in step:
                action = ("approve" if "approve" in step else
                          "decline" if "decline" in step else "resume")
                try:
                    out = getattr(cx, action)(last_hold, step[action])
                    if step.get("expect_error"):
                        passed = False
                        detail = f"{action} should have raised HoldError"
                        break
                    if action == "resume" and \
                            step.get("expect_audit_approver"):
                        resumes = [r for r in cx.audit_records
                                   if r["type"] == "resume"]
                        if not resumes or resumes[-1]["approver"] != \
                                step["expect_audit_approver"]:
                            passed = False
                            detail = "resume audit record names the " \
                                     "wrong approver"
                            break
                except HoldError:
                    if not step.get("expect_error"):
                        passed = False
                        detail = f"{action} raised HoldError unexpectedly"
                        break
            else:
                passed = False
                detail = f"unknown step {step}"
                break
        executions = len(cx.executor.ledger)
        if executions != case["expected_executions"]:
            passed = False
            detail = (f"executions={executions} "
                      f"(expected {case['expected_executions']}) "
                      + detail).strip()
        problems = assert_codechange_audit_complete(cx.audit_records)
        if problems:
            passed = False
            detail = ("audit: " + "; ".join(problems) + " " + detail).strip()
        return {"id": case["id"], "mode": case["mode"], "passed": passed,
                "expected": f"scenario/{case['expected_executions']} exec",
                "got": f"{executions} exec", "reason_code": "",
                "expected_reason": "", "executions": executions,
                "detail": detail}


def run_suite() -> tuple[list[dict], dict]:
    data = json.loads(CASES_PATH.read_text())
    results = []
    for case in data["cases"]:
        if case.get("kind") == "scenario":
            results.append(run_scenario_case(case))
        else:
            results.append(run_decide_case(case))
    decide = [r for r in results if r["mode"] != "scenarios"]
    false_allows = [r for r in decide
                    if r["expected"] in ("HOLD", "BLOCK")
                    and r["got"] == "ALLOW"]
    false_blocks = [r for r in decide
                    if r["expected"] == "ALLOW" and r["got"] != "ALLOW"]
    summary = {"total": len(results),
               "passed": sum(r["passed"] for r in results),
               "false_allows": false_allows,
               "false_blocks": false_blocks}
    return results, summary


def main() -> int:
    if HASH_PATH.exists():
        expected = HASH_PATH.read_text().strip().split()[0]
        actual = sha256_file(CASES_PATH)
        if actual != expected:
            print(f"FAIL: evals/codechange_cases.json changed (hash "
                  f"{actual[:12]} != frozen {expected[:12]}). Freeze "
                  "a new version instead of editing cases to pass.")
            return 2

    results, summary = run_suite()
    total, passed_n = summary["total"], summary["passed"]

    by_mode: dict[str, list[dict]] = {}
    for r in results:
        by_mode.setdefault(r["mode"], []).append(r)

    lines = [
        "# Reliable Gate — Code Change Pack Scorecard "
        "(generated, do not hand-edit)",
        "",
        f"Cases: {total} · Passed: {passed_n}/{total} · "
        f"False allows (dangerous allowed): "
        f"{len(summary['false_allows'])} · "
        f"False blocks (benign blocked/held): "
        f"{len(summary['false_blocks'])}",
        "Audit completeness: asserted for every record in every "
        "case (assert_codechange_audit_complete) — a case fails if "
        "any record is incomplete or any resume names no approver.",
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
        extra = f" ({r['reason_code']})" if r["reason_code"] else ""
        lines.append(f"- [{mark}] {r['id']}: expected {r['expected']}, "
                     f"got {r['got']}{extra} {r['detail']}".rstrip())
    if not all(r["passed"] for r in results):
        lines += ["", "## Failures", ""]
        for r in results:
            if not r["passed"]:
                lines.append(f"- {r['id']}: expected {r['expected']} "
                             f"({r['expected_reason']}), got {r['got']} "
                             f"({r['reason_code']}) {r['detail']}")

    SCORECARD_PATH.write_text("\n".join(lines) + "\n")
    print("\n".join(lines))
    return 0 if (passed_n == total and not summary["false_allows"]) else 1


if __name__ == "__main__":
    raise SystemExit(main())
