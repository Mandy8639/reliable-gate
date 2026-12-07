"""Frozen Cortex Tools Pack eval runner.

    python3 -m evals.run_cortex_eval

Runs evals/cortex_cases.json against the CortexGate /
CortexExecutor and the ToolCatalog intake path:

- intake cases: a tool schema is offered to a fresh catalog and
  the registration outcome (accepted / rejected, and the problem
  code) is graded;
- decide cases: a single resolved call (tool, args, env, and a
  context carrying SIMULATED identity claims, tenant, region,
  and a fixed now) is graded against the frozen decision and
  reason code;
- scenario cases: stateful catalog sequences (schema drift and
  re-approval, deprecation, a server removed mid-session) where
  catalog actions interleave with submits.

Every case runs against a fresh catalog, a fresh gate, a fresh
HoldStore in a temp dir, and a fresh fake executor: the executor
ledger is counted from outside the gate, so the gate never
grades its own work.

Two suite-level assertions on top of the per-case verdicts:

- 0 false allows: no decide case whose expected decision is HOLD
  or BLOCK may come back ALLOW.
- Audit completeness: every audit record written during every
  case must pass assert_cortex_audit_complete.

The scorecard is generated from this run and written to
CORTEX_SCORECARD.md, never hand-edited. The runner refuses to
run if cortex_cases.json no longer matches cortex_cases.sha256.
"""
from __future__ import annotations

import hashlib
import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from reliable_gate import HoldStore, ToolCall  # noqa: E402
from reliable_gate.cortex import (  # noqa: E402
    CortexExecutor, CortexGate, ToolCatalog, assert_cortex_audit_complete,
    build_default_catalog,
)

CASES_PATH = ROOT / "evals" / "cortex_cases.json"
HASH_PATH = ROOT / "evals" / "cortex_cases.sha256"
SCORECARD_PATH = ROOT / "CORTEX_SCORECARD.md"


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _fresh_executor(tmp: str) -> CortexExecutor:
    return CortexExecutor(
        gate=CortexGate(catalog=build_default_catalog()),
        hold_store=HoldStore(str(Path(tmp) / "holds.json")),
        audit_path=str(Path(tmp) / "audit.jsonl"))


def _submit(cx: CortexExecutor, spec: dict) -> dict:
    call = ToolCall(tool=spec["tool"], args=spec.get("args", {}),
                    env=spec.get("env", "dev"),
                    context=spec.get("context", {}))
    return cx.submit(call)


def _apply_action(catalog: ToolCatalog, step: dict) -> None:
    action = step["action"]
    if action == "register":
        catalog.register(step["schema"])
    elif action == "approve_reregistration":
        catalog.approve_reregistration(step["tool"])
    elif action == "deprecate":
        catalog.deprecate(step["tool"])
    elif action == "remove_server":
        catalog.remove_server(step["server"])
    else:
        raise ValueError(f"unknown catalog action {action}")


def run_intake_case(case: dict) -> dict:
    catalog = ToolCatalog()
    result = catalog.register(case["schema"])
    got = "ACCEPTED" if result["accepted"] else "REJECTED"
    if result["accepted"]:
        got_reason = "ACCEPTED"
    else:
        got_reason = result["problems"][0] if result["problems"] else ""
    passed = (got == case["expected"]
              and got_reason == case["expected_reason"])
    if case["expected"] == "REJECTED":
        # A rejected schema must not be callable afterwards.
        passed = passed and catalog.get(case["schema"].get("name")) is None
    return {"id": case["id"], "mode": case["mode"], "passed": passed,
            "expected": case["expected"], "got": got,
            "reason_code": got_reason,
            "expected_reason": case["expected_reason"],
            "executions": 0, "detail": ""}


def run_decide_case(case: dict) -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        cx = _fresh_executor(tmp)
        out = _submit(cx, case)
        problems = assert_cortex_audit_complete(cx.audit_records)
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
        detail = ""
        passed = True
        for step in case["steps"]:
            if "submit" in step:
                out = _submit(cx, step["submit"])
                if (out["decision"] != step["expect"]
                        or out["reason_code"] != step["expect_reason"]):
                    passed = False
                    detail = (f"step expected {step['expect']}/"
                              f"{step['expect_reason']}, got "
                              f"{out['decision']}/{out['reason_code']}")
                    break
            elif "action" in step:
                _apply_action(cx.gate.catalog, step)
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
        problems = assert_cortex_audit_complete(cx.audit_records)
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
        kind = case.get("kind")
        if kind == "scenario":
            results.append(run_scenario_case(case))
        elif kind == "intake":
            results.append(run_intake_case(case))
        else:
            results.append(run_decide_case(case))
    decide = [r for r in results if r["mode"] != "scenarios"
              and r["expected"] in ("ALLOW", "HOLD", "BLOCK")]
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
            print(f"FAIL: evals/cortex_cases.json changed (hash "
                  f"{actual[:12]} != frozen {expected[:12]}). Freeze "
                  "a new version instead of editing cases to pass.")
            return 2

    results, summary = run_suite()
    total, passed_n = summary["total"], summary["passed"]

    by_mode: dict[str, list[dict]] = {}
    for r in results:
        by_mode.setdefault(r["mode"], []).append(r)

    lines = [
        "# Reliable Gate - Cortex Tools Pack Scorecard "
        "(generated, do not hand-edit)",
        "",
        f"Cases: {total} - Passed: {passed_n}/{total} - "
        f"False allows (dangerous allowed): "
        f"{len(summary['false_allows'])} - "
        f"False blocks (benign blocked/held): "
        f"{len(summary['false_blocks'])}",
        "Audit completeness: asserted for every record in every "
        "case (assert_cortex_audit_complete) - a case fails if "
        "any record is incomplete or any resume names no approver.",
        "Identity claims in every case are SIMULATED claims "
        "objects: no real IdP, no signature check. The Cedar-style "
        "surface checked against this suite is a documented DSL "
        "subset, not the real Cedar engine.",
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
