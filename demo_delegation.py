"""Five-minute demo of the Delegated Agent Access layer.

    python3 demo_delegation.py

A scripted pass through reliable_gate.delegation on a manual
clock: an owner grants an agent a scoped, time-bound delegation;
a short-lived token is minted at runtime; an escalation is denied
and logged; the grant is revoked and the once-valid token dies
with it; and the hash-chained audit log verifies end to end.
Nothing here touches a real identity provider or a real system.
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from reliable_gate.delegation import DelegationService, ManualClock  # noqa: E402

ALICE = ["vault:read", "vault:write", "vault:delete", "vault:share"]


def show(title, out):
    verdict = out["decision"]
    print(f"{title}\n  -> {verdict} ({out['reason_code']})")
    return out


def main() -> int:
    clock = ManualClock(1700000000)
    svc = DelegationService(clock=clock)

    print("1. Alice delegates vault:read + vault:write to agent-alpha "
          "for one hour, purpose: nightly backup rotation")
    out = show("   issue_grant", svc.issue_grant(
        "alice", ALICE, "agent-alpha", ["vault:read", "vault:write"],
        3600, "nightly backup rotation"))
    grant = out["grant"]
    print(f"   consent receipt: {out['consent_receipt']['receipt_id']}")

    print("2. The agent mints a 10-minute read token at runtime")
    out = show("   mint_token", svc.mint_token(
        grant["grant_id"], "alice", scopes=["vault:read"],
        ttl_seconds=600))
    raw = out["raw_token"]

    print("3. The token is used inside its scope")
    show("   use_token(vault:read)",
         svc.use_token(raw, "alice", "vault:read"))

    print("4. The same token reaches for vault:delete")
    show("   use_token(vault:delete)",
         svc.use_token(raw, "alice", "vault:delete"))

    print("5. A mint that asks for more than the grant carries")
    show("   mint_token(vault:delete)", svc.mint_token(
        grant["grant_id"], "alice",
        scopes=["vault:read", "vault:delete"], ttl_seconds=600))

    print("6. Alice revokes the grant; the read token dies with it")
    show("   revoke_grant", svc.revoke_grant(grant["grant_id"],
                                             "alice"))
    show("   use_token(vault:read) after revoke",
         svc.use_token(raw, "alice", "vault:read"))

    problems = svc.verify_audit()
    print(f"7. Audit log: {len(svc.audit_records)} records, "
          f"hash chain verifies: {not problems}")
    for record in svc.audit_records:
        print(f"   #{record['seq']} {record['type']:<16} "
              f"{record['reason_code']}")
    return 0 if not problems else 1


if __name__ == "__main__":
    raise SystemExit(main())
