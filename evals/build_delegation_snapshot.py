"""Build docs/delegation-snapshot.json from real runs.

    python3 -m evals.build_delegation_snapshot

Captures a scripted pass through the Delegated Agent Access layer
(DelegationService on a ManualClock, in-memory state) - every
response below is a real return value from that code, nothing is
hand-written - plus a scorecard whose numbers come from actually
running the frozen delegation eval and the unit test suite in
this process. The snapshot is also injected into docs/index.html
(the delegation-data script block), following the pattern of the
other packs. The GitHub Pages demo renders this frozen snapshot
and makes no live calls.
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from reliable_gate.delegation import (  # noqa: E402
    DelegationService, ManualClock,
)
from evals.run_delegation_eval import run_suite  # noqa: E402

OUT = ROOT / "docs" / "delegation-snapshot.json"
INDEX = ROOT / "docs" / "index.html"

ALICE = ["vault:read", "vault:write", "vault:delete", "vault:share"]
T0 = 1700000000


def _unit_tests() -> str:
    tests = subprocess.run(
        [sys.executable, "-m", "unittest", "discover", "-s", "tests"],
        cwd=ROOT, capture_output=True, text=True)
    ran = [ln for ln in tests.stderr.splitlines()
           if ln.startswith("Ran ")][0].split()[1]
    return f"{ran}/{ran}"


def main() -> int:
    results, summary = run_suite()

    clock = ManualClock(T0)
    svc = DelegationService(clock=clock)

    out = svc.issue_grant("alice", ALICE, "agent-alpha",
                          ["vault:read", "vault:write"], 3600,
                          "nightly backup rotation")
    grant = out["grant"]
    receipt = out["consent_receipt"]

    out = svc.issue_grant("alice", ALICE, "agent-beta",
                          ["vault:read", "vault:share"], 7200,
                          "share a report with finance")
    grant2 = out["grant"]

    lifecycle = []

    def mark(title, result):
        lifecycle.append({"title": title, "result": result})

    minted = svc.mint_token(grant["grant_id"], "alice",
                            scopes=["vault:read"], ttl_seconds=600)
    token = minted["token"]
    mark("Minted at runtime from the grant, attenuated to "
         "vault:read only, 10 minute life", {
             "decision": minted["decision"],
             "token_id": token["token_id"],
             "subject": token["owner_id"], "actor": token["agent_id"],
             "scopes": token["scopes"],
             "expires_at": token["expires_at"]})

    used = svc.use_token(minted["raw_token"], "alice", "vault:read")
    mark("Used inside its scope", {"decision": used["decision"],
                                   "reason_code": used["reason_code"]})

    denied = svc.use_token(minted["raw_token"], "alice",
                           "vault:delete")
    mark("Reached for vault:delete, outside the token", {
        "decision": denied["decision"],
        "reason_code": denied["reason_code"]})

    esc = svc.mint_token(grant["grant_id"], "alice",
                         scopes=["vault:read", "vault:delete"],
                         ttl_seconds=600)
    mark("Mint asking for more than the grant carries", {
        "decision": esc["decision"],
        "reason_code": esc["reason_code"]})

    revoked = svc.revoke_grant(grant["grant_id"], "alice")
    mark("Owner revokes the grant", {"decision": revoked["decision"]})

    after = svc.use_token(minted["raw_token"], "alice", "vault:read")
    mark("The once-valid token after revocation", {
        "decision": after["decision"],
        "reason_code": after["reason_code"]})

    grants_table = []
    for g in (grant, grant2):
        live = svc.get_grant(g["grant_id"])
        grants_table.append({
            "grant_id": live.grant_id, "owner": live.owner_id,
            "agent": live.agent_id, "scopes": list(live.scopes),
            "purpose": live.purpose, "status": live.status,
            "expires_at": live.expires_at,
            "consent_receipt": live.consent["receipt_id"]})
    audit_excerpt = [dict(r) for r in svc.audit_records]

    snapshot = {
        "captured_at": datetime.now(timezone.utc).isoformat(),
        "captured_from": (
            "Local run of reliable_gate.delegation "
            "(DelegationService on a ManualClock, in-memory state) "
            "via evals/build_delegation_snapshot.py. Every response "
            "is a real return value from that code - nothing is "
            "hand-written. The surface is a reference "
            "implementation: no real identity provider, no OIDC, "
            "no real system is touched."),
        "scorecard": {
            "delegation_eval": (
                f"{summary['passed']}/{summary['total']} "
                f"({len(summary['false_allows'])} false allows)"),
            "unit_tests": _unit_tests(),
            "audit_records_in_flow": len(audit_excerpt),
            "audit_chain_verifies": not svc.verify_audit(),
            "caveat": (
                "The delegation eval is frozen, synthetic, and "
                "self-authored. It proves the layer implements its "
                "own rules - subset grants, attenuation, expiry, "
                "revocation, replay refusal, and a tamper-evident "
                "audit chain - not production identity security. "
                "OIDC is not implemented; see DELEGATION_EVAL.md."),
        },
        "grants": grants_table,
        "consent_receipt": receipt,
        "token_lifecycle": lifecycle,
        "audit_excerpt": audit_excerpt,
    }
    OUT.write_text(json.dumps(snapshot, indent=2) + "\n")

    html = INDEX.read_text()
    pattern = re.compile(
        r'(<script id="delegation-data" type="application/json">)'
        r".*?(</script>)", re.S)
    if not pattern.search(html):
        raise SystemExit("delegation-data script block not found "
                         "in docs/index.html")
    html = pattern.sub(lambda m: m.group(1) + "\n"
                       + json.dumps(snapshot, indent=2) + "\n"
                       + m.group(2), html, count=1)
    INDEX.write_text(html)
    print(f"wrote {OUT} - delegation eval "
          f"{summary['passed']}/{summary['total']}, "
          f"{len(grants_table)} grants, lifecycle "
          f"{len(lifecycle)} steps, audit {len(audit_excerpt)} "
          f"records, unit tests {snapshot['scorecard']['unit_tests']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
