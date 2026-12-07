"""Frozen Cortex Rego parity eval runner.

    python3 -m evals.run_cortex_rego_parity_eval

For every case listed in evals/cortex_parity_cases.json
(hash-guarded), this runner loads the SAME frozen case from
evals/cortex_cases.json (whose own hash guard is checked too),
derives the Rego input document with
evals/cortex_parity_common.py, invokes the Python CortexGate on
the case, runs `opa eval` on appsec/rego/cortex.rego, and
asserts all three decisions AND reason codes agree: Python gate
== Rego policy == frozen expectation.

The original 49-case code-change parity suite
(evals/rego_parity_cases.json, evals/run_rego_parity_eval.py) is
a separate file and is untouched by this runner.

If opa is unavailable the runner fails loudly (exit 2), the
same rule as the code-change parity runner. CI installs the
pinned opa static binary before running this.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from reliable_gate import ToolCall  # noqa: E402
from reliable_gate.cortex import CortexGate  # noqa: E402
from evals.cortex_parity_common import rego_input  # noqa: E402

CASES_PATH = ROOT / "evals" / "cortex_parity_cases.json"
HASH_PATH = ROOT / "evals" / "cortex_parity_cases.sha256"
SOURCE_PATH = ROOT / "evals" / "cortex_cases.json"
SOURCE_HASH_PATH = ROOT / "evals" / "cortex_cases.sha256"
REGO_PATH = ROOT / "appsec" / "rego" / "cortex.rego"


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


def rego_decision(opa: str, data: dict, tmp: str) -> tuple[str, str]:
    input_path = Path(tmp) / "input.json"
    input_path.write_text(json.dumps(data))
    proc = subprocess.run(
        [opa, "eval", "--data", str(REGO_PATH),
         "--input", str(input_path), "--format", "json",
         "data.cortex.result"],
        capture_output=True, text=True, timeout=120)
    if proc.returncode != 0:
        raise RuntimeError(
            f"opa eval failed ({proc.returncode}): "
            f"{proc.stderr.strip()[:500]}")
    value = json.loads(proc.stdout)["result"][0]["expressions"][0]["value"]
    return value["decision"], value["reason_code"]


def main() -> int:
    for path, hash_path in ((CASES_PATH, HASH_PATH),
                            (SOURCE_PATH, SOURCE_HASH_PATH)):
        problem = check_hash(path, hash_path)
        if problem:
            print(f"FAIL: {problem}")
            return 2

    opa = os.environ.get("OPA") or shutil.which("opa")
    if not opa:
        print("FAIL: opa binary not found (set OPA or put opa on "
              "PATH). Refusing to skip: parity that never runs is "
              "not evidence.")
        return 2

    parity = json.loads(CASES_PATH.read_text())
    source = json.loads(SOURCE_PATH.read_text())
    by_id = {c["id"]: c for c in source["cases"]}

    results = []
    with tempfile.TemporaryDirectory() as tmp:
        for case_id in parity["case_ids"]:
            case = by_id[case_id]
            py = python_decision(case)
            try:
                rg = rego_decision(opa, rego_input(case), tmp)
            except RuntimeError as exc:
                print(f"FAIL: {exc}")
                return 2
            expected = (case["expected"], case["expected_reason"])
            passed = py == rg == expected
            results.append((case_id, expected, py, rg, passed))
            mark = "PASS" if passed else "FAIL"
            print(f"- [{mark}] {case_id}: expected "
                  f"{expected[0]}/{expected[1]}, python "
                  f"{py[0]}/{py[1]}, rego {rg[0]}/{rg[1]}")

    passed_n = sum(1 for r in results if r[4])
    print(f"Cortex Rego parity: {passed_n}/{len(results)} cases where "
          "Python gate, Rego policy, and the frozen expectation "
          "all agree (decision and reason code).")
    return 0 if passed_n == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
