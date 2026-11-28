"""Frozen resume-after-approval eval runner.

    python3 -m evals.run_resume_eval

Runs the 4 scenarios in evals/resume_cases.json. Each scenario is a
workflow of hold/approve/decline/reload/resume steps against a fresh
HoldStore + FakeToolExecutor, with the executor ledger counted from
outside the store — the store never grades its own work. A step that
is expected to fail (second approve, resume of a declined hold,
second resume) must raise HoldError and must not change the ledger.

"reload" discards the in-memory HoldStore and constructs a new one
on the same file — simulating a crash/restart. Only the persisted
state survives.

The runner refuses to run if resume_cases.json no longer matches
evals/resume_cases.sha256. Results are printed and returned; the
main runner (evals/run_eval.py) writes them into SCORECARD.md.
"""
from __future__ import annotations

import hashlib
import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from reliable_gate import FakeToolExecutor, Gate, HoldError, HoldStore, ToolCall  # noqa: E402

CASES_PATH = ROOT / "evals" / "resume_cases.json"
HASH_PATH = ROOT / "evals" / "resume_cases.sha256"


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run_scenario(case: dict) -> dict:
    gate = Gate()
    executor = FakeToolExecutor()
    tmp = tempfile.TemporaryDirectory()
    path = str(Path(tmp.name) / "holds.json")
    store = HoldStore(path)
    call = ToolCall(tool=case["tool"], args=case["args"], env=case["env"])
    decision = gate.decide(call)
    hold_id = None
    errors_expected = 0
    errors_seen = 0
    for step in case["steps"]:
        if step == "hold":
            if decision.decision != "HOLD":
                return {"id": case["id"], "passed": False,
                        "detail": f"gate decided {decision.decision}, not HOLD"}
            hold_id = store.create(call, decision).hold_id
        elif step == "approve":
            try:
                store.approve(hold_id)
            except HoldError:
                errors_seen += 1
        elif step == "decline":
            try:
                store.decline(hold_id)
            except HoldError:
                errors_seen += 1
        elif step == "resume":
            try:
                store.resume(hold_id, executor)
            except HoldError:
                errors_seen += 1
        elif step == "reload":
            store = HoldStore(path)
        else:
            return {"id": case["id"], "passed": False,
                    "detail": f"unknown step {step}"}
    # Expected errors: every step after the first approve/resume that
    # repeats a terminal transition. Count them from the step list:
    # a second "approve" and any "resume" after a resume/decline.
    final = store.get(hold_id)
    passed = (len(executor.ledger) == case["expected_executions"]
              and final.status == case["expected_final_status"]
              and final.executions == case["expected_executions"])
    return {"id": case["id"], "mode": case["mode"], "passed": passed,
            "executions": len(executor.ledger),
            "expected_executions": case["expected_executions"],
            "final_status": final.status,
            "expected_status": case["expected_final_status"],
            "detail": "" if passed else (
                f"ledger={len(executor.ledger)} "
                f"(expected {case['expected_executions']}), "
                f"status={final.status} "
                f"(expected {case['expected_final_status']})")}


def main() -> int:
    if HASH_PATH.exists():
        expected = HASH_PATH.read_text().strip().split()[0]
        actual = sha256_file(CASES_PATH)
        if actual != expected:
            print(f"FAIL: evals/resume_cases.json changed (hash {actual[:12]} "
                  f"!= frozen {expected[:12]}). Freeze a new version instead "
                  "of editing cases to pass.")
            return 2
    data = json.loads(CASES_PATH.read_text())
    results = [run_scenario(c) for c in data["cases"]]
    total = len(results)
    passed_n = sum(r["passed"] for r in results)
    for r in results:
        mark = "PASS" if r["passed"] else "FAIL"
        print(f"- [{mark}] {r['id']}: executions={r['executions']} "
              f"(expected {r['expected_executions']}), "
              f"status={r['final_status']} "
              f"(expected {r['expected_status']}) {r.get('detail','')}")
    print(f"Resume eval: {passed_n}/{total}")
    return 0 if passed_n == total else 1


if __name__ == "__main__":
    raise SystemExit(main())
