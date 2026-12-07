"""Frozen Cortex Cedar-style parity eval runner.

    python3 -m evals.run_cortex_cedar_parity_eval

For every case listed in evals/cortex_parity_cases.json
(hash-guarded), this runner loads the SAME frozen case from
evals/cortex_cases.json (hash guard checked too), derives the
policy document with evals/cortex_parity_common.py, invokes the
Python CortexGate on the case, evaluates the Cedar-style policy
file (appsec/cedar/cortex_policies.cedar) with the DSL subset
evaluator in reliable_gate/cortex_cedar.py, and asserts all
three decisions AND reason codes agree: Python gate ==
Cedar-style subset == frozen expectation.

Honest label, repeated where it matters: the Cedar-style
surface is a documented DSL subset implemented in this repo.
It is NOT the real Cedar engine or language, and this runner
does not invoke any Cedar tooling. See appsec/cedar/README.md.
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from reliable_gate import ToolCall  # noqa: E402
from reliable_gate.cortex import CortexGate  # noqa: E402
from reliable_gate.cortex_cedar import (  # noqa: E402
    evaluate_policies, parse_policies,
)
from evals.cortex_parity_common import cedar_doc  # noqa: E402

CASES_PATH = ROOT / "evals" / "cortex_parity_cases.json"
HASH_PATH = ROOT / "evals" / "cortex_parity_cases.sha256"
SOURCE_PATH = ROOT / "evals" / "cortex_cases.json"
SOURCE_HASH_PATH = ROOT / "evals" / "cortex_cases.sha256"
POLICY_PATH = ROOT / "appsec" / "cedar" / "cortex_policies.cedar"


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_hash(path: Path, hash_path: Path) -> str | None:
    if not hash_path.exists():
        return f"missing hash guard {hash_path.name}"
    expected = hash_path.read_text().strip().split()[0]
    actual = sha256_file(path)
    if actual != expected:
        return (f"{path.name} changed (hash {actual[:12]} != frozen "
                f"{expected[:12]}). Freeze a new version instead of "
                "editing cases to pass.")
    return None


def python_decision(case: dict) -> tuple[str, str]:
    gate = CortexGate()
    call = ToolCall(tool=case["tool"], args=case.get("args", {}),
                    env=case.get("env", "dev"),
                    context=case.get("context", {}))
    decision = gate.decide(call)
    return decision.decision, decision.reason_code


def main() -> int:
    for path, hash_path in ((CASES_PATH, HASH_PATH),
                            (SOURCE_PATH, SOURCE_HASH_PATH)):
        problem = check_hash(path, hash_path)
        if problem:
            print(f"FAIL: {problem}")
            return 2

    try:
        statements = parse_policies(POLICY_PATH.read_text())
    except ValueError as exc:
        print(f"FAIL: Cedar-style policy file does not parse in "
              f"the documented DSL subset: {exc}")
        return 2

    parity = json.loads(CASES_PATH.read_text())
    source = json.loads(SOURCE_PATH.read_text())
    by_id = {c["id"]: c for c in source["cases"]}

    results = []
    for case_id in parity["case_ids"]:
        case = by_id[case_id]
        py = python_decision(case)
        cd = evaluate_policies(statements, cedar_doc(case))
        expected = (case["expected"], case["expected_reason"])
        passed = py == cd == expected
        results.append((case_id, expected, py, cd, passed))
        mark = "PASS" if passed else "FAIL"
        print(f"- [{mark}] {case_id}: expected "
              f"{expected[0]}/{expected[1]}, python "
              f"{py[0]}/{py[1]}, cedar-style subset "
              f"{cd[0]}/{cd[1]}")

    passed_n = sum(1 for r in results if r[4])
    print(f"Cortex Cedar-style parity: {passed_n}/{len(results)} cases "
          "where Python gate, the Cedar-style DSL subset, and the "
          "frozen expectation all agree (decision and reason code). "
          "The Cedar-style surface is a documented DSL subset, not "
          "the real Cedar engine.")
    return 0 if passed_n == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
