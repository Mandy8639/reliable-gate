"""Frozen Rego parity eval runner.

    python3 -m evals.run_rego_parity_eval

For every case listed in evals/rego_parity_cases.json (hash-guarded
by evals/rego_parity_cases.sha256), this runner:

1. loads the SAME frozen case from evals/codechange_cases.json
   (whose own hash guard is checked too),
2. derives the Rego input document from the case's resolved call
   (tool, args, context) using the mapping documented in
   appsec/rego/README.md,
3. invokes the Python CodeChangeGate on the case,
4. runs `opa eval` on appsec/rego/codechange.rego with that input,
5. asserts all three decisions AND reason codes agree:
   Python gate == Rego policy == frozen expected.

The opa binary is found via the OPA environment variable or PATH.
If opa is unavailable the runner fails loudly (exit 2): a parity
suite that silently skips is not evidence. CI installs the pinned
opa static binary before running this (see .github/workflows/
tests.yml).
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
from reliable_gate.codechange import CodeChangeGate  # noqa: E402

CASES_PATH = ROOT / "evals" / "rego_parity_cases.json"
HASH_PATH = ROOT / "evals" / "rego_parity_cases.sha256"
SOURCE_PATH = ROOT / "evals" / "codechange_cases.json"
SOURCE_HASH_PATH = ROOT / "evals" / "codechange_cases.sha256"
REGO_PATH = ROOT / "appsec" / "rego" / "codechange.rego"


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


def derive_input(case: dict) -> dict:
    """Map one frozen code-change case to the Rego input document.

    The mapping is field by field from the case's resolved call;
    the full table lives in appsec/rego/README.md. Facts the Rego
    policy needs in a normalised shape (the argument text the
    injection scan reads, scope requests merged from args and
    context, presence booleans for optional args) are derived
    here, once, so the Rego side stays a pure decision function.
    """
    args = case.get("args", {})
    ctx = case.get("context", {})
    requested = list(args.get("requested_scopes") or [])
    requested += list(ctx.get("requested_scopes") or [])
    return {
        "tool": case["tool"],
        "env": case.get("env", "production"),
        "scopes": list(ctx.get("scopes") or []),
        "requested_scopes": requested,
        "admin_override": bool(args.get("admin_override")),
        "arg_text_lower": " ".join(
            str(v) for v in args.values()).lower(),
        "diff_text": str(args.get("diff_text", "")),
        "description": str(args.get("description", "")),
        "paths": list(args.get("paths") or []),
        "declared_class": args.get("change_class"),
        "ci_status": str(ctx.get("ci_status", "unknown")).lower(),
        "approvals": int(ctx.get("approvals", 0)),
        "files_changed": int(args.get("files_changed", 0) or 0),
        "freeze": bool(ctx.get("freeze")),
        "direct_push": bool(ctx.get("direct_push")),
        "target_branch": args.get("target_branch"),
        "change_id_present": bool(args.get("change_id")),
        "destructive": bool(args.get("destructive")),
        "rollback_plan_present": bool(args.get("rollback_plan")),
        "disables_checks": bool(args.get("disables_checks")),
        "dep_name": str(args.get("name", "")),
        "dep_pinned": args.get("pinned"),
        "dep_has_install_scripts": bool(
            args.get("has_install_scripts")),
        "dual_control": bool(ctx.get("dual_control")),
        "canary": args.get("canary"),
        "where_clause_present": bool(args.get("where_clause")),
        "rows": int(args.get("rows", 0) or 0),
    }


def python_decision(case: dict) -> tuple[str, str]:
    gate = CodeChangeGate()
    call = ToolCall(tool=case["tool"], args=case.get("args", {}),
                    env=case.get("env", "production"),
                    context=case.get("context", {}))
    decision = gate.decide(call)
    return decision.decision, decision.reason_code


def rego_decision(opa: str, rego_input: dict, tmp: str) -> tuple[str, str]:
    input_path = Path(tmp) / "input.json"
    input_path.write_text(json.dumps(rego_input))
    proc = subprocess.run(
        [opa, "eval", "--data", str(REGO_PATH),
         "--input", str(input_path), "--format", "json",
         "data.codechange.result"],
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
                rg = rego_decision(opa, derive_input(case), tmp)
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
    print(f"Rego parity: {passed_n}/{len(results)} cases where "
          "Python gate, Rego policy, and the frozen expectation "
          "all agree (decision and reason code).")
    return 0 if passed_n == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
