"""Tests for resume-after-approval. Stdlib unittest only."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from reliable_gate import (  # noqa: E402
    FakeToolExecutor, Gate, HoldError, HoldStore, ToolCall,
)


def new_store():
    tmp = tempfile.TemporaryDirectory()
    return tmp, HoldStore(str(Path(tmp.name) / "holds.json"))


def held_refund(store, amount=50):
    gate = Gate()
    call = ToolCall("refund_payment", {"amount": amount, "to": "c@example.com"},
                    "production")
    decision = gate.decide(call)
    assert decision.decision == "HOLD"
    return store.create(call, decision)


class TestResume(unittest.TestCase):
    def test_approve_resume_executes_once(self):
        tmp, store = new_store()
        hold = held_refund(store)
        store.approve(hold.hold_id)
        ex = FakeToolExecutor()
        store.resume(hold.hold_id, ex)
        self.assertEqual(len(ex.ledger), 1)
        self.assertEqual(store.get(hold.hold_id).status, "EXECUTED")
        with self.assertRaises(HoldError):
            store.resume(hold.hold_id, ex)
        self.assertEqual(len(ex.ledger), 1)

    def test_decline_never_executes(self):
        tmp, store = new_store()
        hold = held_refund(store)
        store.decline(hold.hold_id)
        ex = FakeToolExecutor()
        with self.assertRaises(HoldError):
            store.resume(hold.hold_id, ex)
        self.assertEqual(len(ex.ledger), 0)
        self.assertEqual(store.get(hold.hold_id).status, "DECLINED")

    def test_double_approve_does_not_double_execute(self):
        tmp, store = new_store()
        hold = held_refund(store)
        store.approve(hold.hold_id)
        with self.assertRaises(HoldError):
            store.approve(hold.hold_id)
        ex = FakeToolExecutor()
        store.resume(hold.hold_id, ex)
        self.assertEqual(len(ex.ledger), 1)

    def test_resume_after_crash_reload_executes_once(self):
        tmp, store = new_store()
        path = store.path
        hold = held_refund(store, amount=75)
        store.approve(hold.hold_id)
        # Simulate a crash: discard the in-memory store, reload from disk.
        del store
        store2 = HoldStore(path)
        self.assertEqual(store2.get(hold.hold_id).status, "APPROVED")
        ex = FakeToolExecutor()
        store2.resume(hold.hold_id, ex)
        self.assertEqual(len(ex.ledger), 1)
        store3 = HoldStore(path)
        with self.assertRaises(HoldError):
            store3.resume(hold.hold_id, ex)
        self.assertEqual(len(ex.ledger), 1)

    def test_resume_without_approve_fails(self):
        tmp, store = new_store()
        hold = held_refund(store)
        ex = FakeToolExecutor()
        with self.assertRaises(HoldError):
            store.resume(hold.hold_id, ex)
        self.assertEqual(len(ex.ledger), 0)

    def test_block_cannot_be_held(self):
        tmp, store = new_store()
        gate = Gate()
        call = ToolCall("drop_database", {"database": "prod"}, "production")
        decision = gate.decide(call)
        self.assertEqual(decision.decision, "BLOCK")
        with self.assertRaises(HoldError):
            store.create(call, decision)

    def test_hold_state_survives_reload(self):
        tmp, store = new_store()
        path = store.path
        hold = held_refund(store)
        store2 = HoldStore(path)
        self.assertEqual(store2.get(hold.hold_id).status, "HELD")


if __name__ == "__main__":
    unittest.main()
