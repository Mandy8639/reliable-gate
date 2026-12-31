"""Disk faults in the hold store: memory must never run ahead of disk."""
import os
import tempfile
import unittest
from unittest import mock

from reliable_gate import Decision, HoldError, HoldStore, ToolCall
from reliable_gate.audit import FakeToolExecutor

HOLD = Decision("HOLD", "IRREVERSIBLE_HOLD", "r", "refund_payment", "production")


def call(n=1):
    return ToolCall("refund_payment", {"amount": n}, "production", {})


class DiskFaults(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.dir.name, "holds.json")
        self.store, self.ex = HoldStore(self.path), FakeToolExecutor()

    def tearDown(self):
        self.dir.cleanup()

    def disk_full(self, after=0):
        """os.replace works ``after`` times, then the disk is full."""
        real, n = os.replace, {"left": after}

        def replace(a, b):
            if n["left"] <= 0:
                raise OSError(28, "No space left on device")
            n["left"] -= 1
            return real(a, b)
        return mock.patch("reliable_gate.resume.os.replace", replace)

    def on_disk(self, hold_id):
        return HoldStore(self.path).get(hold_id).status

    def test_failed_create_leaves_no_hold(self):
        with self.disk_full(), self.assertRaises(OSError):
            self.store.create(call(), HOLD)
        self.assertEqual(self.store.create(call(), HOLD).status, "HELD")
        self.assertTrue(os.path.exists(self.path))

    def test_failed_approve_cannot_be_resumed(self):
        h = self.store.create(call(), HOLD).hold_id
        with self.disk_full(), self.assertRaises(OSError):
            self.store.approve(h)
        self.assertEqual(self.store.get(h).status, "HELD")
        with self.assertRaises(HoldError):
            self.store.resume(h, self.ex)
        self.assertEqual(self.ex.ledger, [])

    def test_failed_decline_stays_held(self):
        h = self.store.create(call(), HOLD).hold_id
        with self.disk_full(), self.assertRaises(OSError):
            self.store.decline(h)
        self.assertEqual(self.store.get(h).status, "HELD")

    def test_no_effect_unless_executing_was_saved(self):
        h = self.store.create(call(), HOLD).hold_id
        self.store.approve(h)
        with self.disk_full(), self.assertRaises(OSError):
            self.store.resume(h, self.ex)
        self.assertEqual(self.ex.ledger, [])
        self.assertEqual(self.on_disk(h), "APPROVED")

    def test_unrecorded_effect_never_runs_twice(self):
        h = self.store.create(call(), HOLD).hold_id
        self.store.approve(h)
        with self.disk_full(after=1), self.assertRaises(OSError):
            self.store.resume(h, self.ex)       # effect ran, EXECUTED not saved
        self.assertEqual(len(self.ex.ledger), 1)
        for store in (self.store, HoldStore(self.path)):
            self.assertEqual(store.get(h).status, "EXECUTING")
            with self.assertRaises(HoldError):
                store.resume(h, self.ex)
        self.assertEqual(len(self.ex.ledger), 1)

    def test_executing_is_on_disk_before_the_effect(self):
        h = self.store.create(call(), HOLD).hold_id
        self.store.approve(h)
        seen = []

        class Spy(FakeToolExecutor):
            def execute(s, c, d):
                seen.append(self.on_disk(h))
                return super().execute(c, d)
        self.store.resume(h, Spy())
        self.assertEqual(seen, ["EXECUTING"])

    def test_only_finished_holds_can_be_removed(self):
        h = self.store.create(call(), HOLD).hold_id
        with self.assertRaises(HoldError):
            self.store.remove([h])
        self.store.decline(h)
        self.store.remove([h])
        with self.assertRaises(HoldError):
            HoldStore(self.path).get(h)


if __name__ == "__main__":
    unittest.main()
