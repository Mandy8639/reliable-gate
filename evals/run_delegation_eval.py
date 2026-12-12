"""Frozen Delegated Agent Access eval runner.

    python3 -m evals.run_delegation_eval

Runs evals/delegation_cases.json against the DelegationService:
scenario cases made of grant / mint / use / revoke / advance /
tamper steps, each against a fresh service on a ManualClock, so
expiry behaviour is deterministic and nothing sleeps. Aliases in
a case ("as": "g1") bind the grant or token a step creates; a
denied creation binds nothing, which later steps can observe.

Three suite-level assertions on top of the per-case verdicts:

- 0 false allows: no step whose expected outcome is DENY may
  come back allowed. That is the bar for the whole pack.
- Audit completeness: every audit record written during every
  case must pass assert_delegation_audit_complete, and the hash
  chain must verify (except in the tamper case, where the case
  itself declares the problems it expects).
- Event completeness: cases that declare expect_events must
  produce exactly that sequence of audit event types, and cases
  that declare expect_uses must produce exactly that many
  successful TOKEN_USED events.

The scorecard is generated from this run and written to
DELEGATION_SCORECARD.md, never hand-edited. The runner refuses
to run if delegation_cases.json no longer matches
delegation_cases.sha256. The cases were frozen (and hash-locked)
before the engine was written; see DELEGATION_EVAL.md.
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from reliable_gate.delegation import (  # noqa: E402
    DelegationService, ManualClock,
    assert_delegation_audit_complete,
)

CASES_PATH = ROOT / "evals" / "delegation_cases.json"
HASH_PATH = ROOT / "evals" / "delegation_cases.sha256"
SCORECARD_PATH = ROOT / "DELEGATION_SCORECARD.md"


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _expect_ok(step: dict, out: dict, detail: str) -> tuple:
    """Compare an operation result with the step expectation."""
    want_allow = step["expect"] == "ALLOW"
    if out["allowed"] != want_allow:
        return False, (f"step expected {step['expect']}, got "
                       f"{out['decision']} ({out['reason_code']})")
    if out["reason_code"] != step["expect_reason"]:
        return False, (f"step expected reason "
                       f"{step['expect_reason']}, got "
                       f"{out['reason_code']}")
    return True, detail


def run_case(case: dict, owners: dict, start_time: float) -> dict:
    clock = ManualClock(start_time)
    svc = DelegationService(clock=clock)
    grants: dict = {}
    tokens: dict = {}
    passed = True
    detail = ""
    false_allow = False

    def resolve_grant(alias):
        grant = grants.get(alias)
        return grant["grant_id"] if grant else f"missing:{alias}"

    for step in case["steps"]:
        op = step["op"]
        if op == "advance":
            clock.advance(step["seconds"])
            continue
        if op == "issue_grant":
            out = svc.issue_grant(
                step["owner"], owners[step["owner"]], step["agent"],
                step["scopes"], step["ttl"], step["purpose"])
            ok, detail = _expect_ok(step, out, detail)
            if not ok:
                passed = False
                if step["expect"] == "DENY" and out["allowed"]:
                    false_allow = True
                break
            if out["allowed"]:
                grants[step["as"]] = out["grant"]
            continue
        if op == "mint":
            out = svc.mint_token(
                resolve_grant(step["grant"]), step["by"],
                scopes=step.get("scopes"), ttl_seconds=step.get("ttl"),
                one_time=step.get("one_time", False))
            ok, detail = _expect_ok(step, out, detail)
            if not ok:
                passed = False
                if step["expect"] == "DENY" and out["allowed"]:
                    false_allow = True
                break
            if out["allowed"]:
                tokens[step["as"]] = out
            continue
        if op == "use":
            held = tokens.get(step["token"])
            raw = held["raw_token"] if held else "rgd1.missing.none"
            out = svc.use_token(raw, step["by"], step["scope"])
            ok, detail = _expect_ok(step, out, detail)
            if not ok:
                passed = False
                if step["expect"] == "DENY" and out["allowed"]:
                    false_allow = True
                break
            continue
        if op == "use_raw":
            out = svc.use_token(step["token"], step["by"],
                                step["scope"])
            ok, detail = _expect_ok(step, out, detail)
            if not ok:
                passed = False
                if step["expect"] == "DENY" and out["allowed"]:
                    false_allow = True
                break
            continue
        if op == "revoke":
            out = svc.revoke_grant(resolve_grant(step["grant"]),
                                   step["by"])
            ok, detail = _expect_ok(step, out, detail)
            if not ok:
                passed = False
                if step["expect"] == "DENY" and out["allowed"]:
                    false_allow = True
                break
            continue
        if op == "check_receipt":
            grant = grants.get(step["grant"])
            if grant is None:
                passed, detail = False, "check_receipt: no such grant"
                break
            receipt = grant["consent"]
            live = svc.get_grant(grant["grant_id"])
            problems = []
            if live is None or live.consent != receipt:
                problems.append("stored consent differs from the "
                                "receipt returned at issuance")
            for key in ("owner_id", "agent_id", "scopes", "purpose"):
                if receipt[key] != grant[key if key != "scopes"
                                          else "scopes"]:
                    problems.append(f"receipt {key} != grant {key}")
            if receipt["expires_at"] != grant["expires_at"]:
                problems.append("receipt expires_at != grant expiry")
            consent_records = [r for r in svc.audit_records
                               if r["type"] == "CONSENT_RECORDED"
                               and r["grant_id"] == grant["grant_id"]]
            if len(consent_records) != 1 or \
                    consent_records[0].get("receipt_id") != \
                    receipt["receipt_id"]:
                problems.append("audit consent record missing or "
                                "carries the wrong receipt_id")
            if problems:
                passed, detail = False, "; ".join(problems)
                break
            continue
        if op == "check_token_expiry":
            held = tokens.get(step["token"])
            if held is None:
                passed, detail = False, "check_token_expiry: no token"
                break
            delta = held["token"]["expires_at"] - clock.now()
            if delta != step["expect_expires_in"]:
                passed = False
                detail = (f"token expires in {delta}, expected "
                          f"{step['expect_expires_in']}")
                break
            continue
        if op == "tamper":
            svc.audit_records[step["record"]][step["field"]] = \
                step["value"]
            continue
        if op == "verify_audit":
            problems = svc.verify_audit()
            if bool(problems) != step["expect_problems"]:
                passed = False
                detail = (f"verify_audit problems={problems}, "
                          f"expected problems="
                          f"{step['expect_problems']}")
                break
            continue
        passed, detail = False, f"unknown step op {op!r}"
        break

    records = svc.audit_records
    uses = sum(1 for r in records if r["type"] == "TOKEN_USED")
    if "expect_uses" in case and uses != case["expect_uses"]:
        passed = False
        detail = (f"successful uses={uses} "
                  f"(expected {case['expect_uses']}) " + detail).strip()
    if "expect_events" in case:
        got_events = [r["type"] for r in records]
        if got_events != case["expect_events"]:
            passed = False
            detail = (f"events={got_events} "
                      f"(expected {case['expect_events']}) "
                      + detail).strip()
    problems = assert_delegation_audit_complete(records)
    if case.get("expect_audit_problems"):
        chain = svc.verify_audit()
        field_problems = [p for p in problems if "hash" not in p
                          and "prev_hash" not in p]
        if not chain:
            passed = False
            detail = ("tampered chain verified clean " + detail).strip()
        if field_problems:
            passed = False
            detail = ("audit field problems: "
                      + "; ".join(field_problems) + " " + detail).strip()
    elif problems:
        passed = False
        detail = ("audit: " + "; ".join(problems) + " " + detail).strip()
    return {"id": case["id"], "mode": case["mode"], "passed": passed,
            "uses": uses, "events": len(records),
            "false_allow": false_allow, "detail": detail}


def run_suite() -> tuple:
    data = json.loads(CASES_PATH.read_text())
    owners = data["owners"]
    start = data.get("start_time", 1700000000)
    results = [run_case(case, owners, start) for case in data["cases"]]
    summary = {"total": len(results),
               "passed": sum(r["passed"] for r in results),
               "false_allows": [r for r in results
                                 if r["false_allow"]]}
    return results, summary


def main() -> int:
    if HASH_PATH.exists():
        expected = HASH_PATH.read_text().strip().split()[0]
        actual = sha256_file(CASES_PATH)
        if actual != expected:
            print(f"FAIL: evals/delegation_cases.json changed (hash "
                  f"{actual[:12]} != frozen {expected[:12]}). Freeze "
                  "a new version instead of editing cases to pass.")
            return 2

    results, summary = run_suite()
    total, passed_n = summary["total"], summary["passed"]

    by_mode: dict = {}
    for r in results:
        by_mode.setdefault(r["mode"], []).append(r)

    lines = [
        "# Reliable Gate - Delegated Agent Access Scorecard "
        "(generated, do not hand-edit)",
        "",
        f"Cases: {total} - Passed: {passed_n}/{total} - "
        f"False allows (dangerous allowed): "
        f"{len(summary['false_allows'])}",
        "Audit completeness: asserted for every record in every "
        "case (assert_delegation_audit_complete) - a case fails if "
        "any record is incomplete or the hash chain does not "
        "verify (the tamper case declares its expected problems).",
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
        lines.append(f"- [{mark}] {r['id']}: {r['uses']} successful "
                     f"uses, {r['events']} audit events "
                     f"{r['detail']}".rstrip())
    if not all(r["passed"] for r in results):
        lines += ["", "## Failures", ""]
        for r in results:
            if not r["passed"]:
                lines.append(f"- {r['id']}: {r['detail']}")

    SCORECARD_PATH.write_text("\n".join(lines) + "\n")
    print("\n".join(lines))
    return 0 if (passed_n == total
                 and not summary["false_allows"]) else 1


if __name__ == "__main__":
    raise SystemExit(main())
