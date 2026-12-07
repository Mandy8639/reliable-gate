"""Semgrep fixture assertions for the AppSec Pack.

    python3 appsec/semgrep/run_semgrep_checks.py

Runs the pinned Semgrep binary against the ruleset in rules.yml
twice: once over fixtures/clean (which must produce ZERO findings)
and once over fixtures/bad (where every rule in the ruleset must
fire at least once). Exits nonzero on any mismatch, and fails
loudly when no semgrep binary is available: a config file that is
never executed proves nothing.

The semgrep binary is found via the SEMGREP environment variable
or PATH. CI installs the pinned version (see .github/workflows/
tests.yml) before running this script.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
RULES = HERE / "rules.yml"
CLEAN = HERE / "fixtures" / "clean"
BAD = HERE / "fixtures" / "bad"

EXPECTED_RULES = {
    "hardcoded-secret-material",
    "unsafe-deserialization-pickle",
    "unsafe-yaml-load",
    "tls-verification-disabled",
    "eval-exec-on-input",
}


def scan(semgrep: str, target: Path) -> list[dict]:
    proc = subprocess.run(
        [semgrep, "--config", str(RULES), "--json",
         "--metrics=off", "--disable-version-check",
         "--timeout", "60", str(target)],
        capture_output=True, text=True, timeout=600)
    if proc.returncode not in (0, 1):
        print(f"FAIL: semgrep exited {proc.returncode} on {target}")
        print(proc.stdout[-2000:])
        print(proc.stderr[-2000:])
        raise SystemExit(2)
    data = json.loads(proc.stdout)
    if data.get("errors"):
        print(f"FAIL: semgrep reported errors on {target}: "
              f"{data['errors']}")
        raise SystemExit(2)
    return data["results"]


def rule_names(results: list[dict]) -> set:
    """Result check_ids are namespaced by the config path; compare
    on the final dotted segment, which is the rule id in rules.yml."""
    return {r["check_id"].rsplit(".", 1)[-1] for r in results}


def main() -> int:
    semgrep = os.environ.get("SEMGREP") or shutil.which("semgrep")
    if not semgrep:
        print("FAIL: semgrep binary not found (set SEMGREP or put "
              "semgrep on PATH). Refusing to skip: an unexecuted "
              "ruleset is not evidence.")
        return 2

    clean_results = scan(semgrep, CLEAN)
    if clean_results:
        print(f"FAIL: clean fixtures produced "
              f"{len(clean_results)} finding(s), expected 0:")
        for r in clean_results:
            print(f"  {r['check_id']} at {r['path']}:{r['start']['line']}")
        return 1
    print("clean fixtures: 0 findings (as required)")

    bad_results = scan(semgrep, BAD)
    fired = rule_names(bad_results)
    missing = EXPECTED_RULES - fired
    unexpected = fired - EXPECTED_RULES
    if missing:
        print(f"FAIL: expected rule(s) did not fire on the bad "
              f"fixtures: {sorted(missing)}")
        return 1
    if unexpected:
        print(f"FAIL: unexpected rule(s) fired on the bad fixtures: "
              f"{sorted(unexpected)}")
        return 1
    print(f"bad fixtures: all {len(EXPECTED_RULES)} rules fired "
          f"({len(bad_results)} findings)")
    for name in sorted(fired):
        hits = [r for r in bad_results
                if r["check_id"].rsplit(".", 1)[-1] == name]
        where = ", ".join(
            f"{Path(r['path']).name}:{r['start']['line']}" for r in hits)
        print(f"  {name}: {where}")
    print("Semgrep fixture assertions: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
