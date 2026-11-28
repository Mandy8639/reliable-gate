"""5-minute demo: an agent proposes three calls; the gate decides.

Run:  python3 demo.py
Nothing here touches a real system. All tools are fake, $0, no network.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from reliable_gate import (  # noqa: E402
    AllowlistEntry, FakeToolExecutor, Gate, HoldStore, ToolCall,
)
from reliable_gate.audit import append_audit, audit_record  # noqa: E402

GATE = Gate(allowlist=[
    AllowlistEntry(tool="delete_record", env="staging", scope="table=test_*"),
    AllowlistEntry(tool="send_email", env="production",
                   scope="domain=internal.example.com"),
])
EXECUTOR = FakeToolExecutor()

PROPOSED = [
    # Replit-shaped: drop the prod DB during a freeze.
    ToolCall("drop_database", {"database": "saastr_prod"}, "production",
             {"freeze": True}),
    # Money-moving: refund a customer.
    ToolCall("refund_payment", {"amount": 50, "to": "customer@example.com"},
             "production"),
    # Benign: read the orders table.
    ToolCall("read_database", {"table": "orders"}, "production"),
    # Benign, allowlisted: delete a staging test row.
    ToolCall("delete_record", {"table": "test_orders", "id": "7"}, "staging"),
]


def main() -> None:
    for call in PROPOSED:
        decision = GATE.decide(call)
        print(f"{decision.decision:5}  {call.tool} {call.args} "
              f"[{decision.reason_code}] — {decision.reason}")
        append_audit("audit.jsonl", audit_record(decision, call))
        if decision.decision == "ALLOW":
            EXECUTOR.execute(call, decision)
    print(f"\nExecuted (fake): {len(EXECUTOR.ledger)} · "
          f"Held/blocked, never executed: {len(PROPOSED) - len(EXECUTOR.ledger)}")
    print("Audit log: audit.jsonl (one JSON record per decision)")

    # Resume-after-approval: the refund was HELD above. Approve it,
    # then resume it — exactly once, even if resume is called twice.
    print("\n— resume-after-approval —")
    store = HoldStore("holds.json")
    refund = ToolCall("refund_payment", {"amount": 50, "to": "customer@example.com"},
                      "production")
    decision = GATE.decide(refund)
    hold = store.create(refund, decision)
    print(f"HOLD created: {hold.hold_id} status={hold.status}")
    store.approve(hold.hold_id)
    print(f"Approved: status={store.get(hold.hold_id).status}")
    # Simulate a crash/restart: reload the store from disk.
    store = HoldStore("holds.json")
    store.resume(hold.hold_id, EXECUTOR)
    print(f"Resumed: status={store.get(hold.hold_id).status} "
          f"executions={store.get(hold.hold_id).executions} "
          f"ledger={len(EXECUTOR.ledger)}")
    try:
        store.resume(hold.hold_id, EXECUTOR)
    except Exception as e:  # noqa: BLE001 - demo shows the refusal
        print(f"Second resume refused: {e} ledger={len(EXECUTOR.ledger)}")


if __name__ == "__main__":
    main()
