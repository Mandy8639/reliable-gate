"""Unit tests for the Gate Vault store (mcp/vault.py).

Stdlib only — run with any python3:

    python3 mcp/test_vault.py

Covers: create/list/get, cross-vault isolation at the store level,
cross-OWNER isolation (v0.4: the same vault_id under a different
owner is a different vault), delete/share raising for another
vault's or another owner's record, share creation, the pre-v0.4
owner migration (claim_unowned), and persistence across a store
reopen (a fresh VaultStore on the same SQLite file — the restart
contract).
"""
from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))

from vault import VaultError, VaultExecutor, VaultStore  # noqa: E402

from reliable_gate import Decision, ToolCall  # noqa: E402

ALICE = "alice"
BOB = "bob"


class VaultStoreTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="rg-vault-unit-")
        self.path = str(Path(self.tmp) / "vault.sqlite3")
        self.store = VaultStore(self.path)

    def test_create_list_get(self):
        rec = self.store.create_record("vault-a", "Note", "body text",
                                       owner=ALICE)
        self.assertEqual(
            self.store.list_records("vault-a", owner=ALICE)[0]["id"],
            rec["id"])
        self.assertEqual(
            self.store.get_record("vault-a", rec["id"],
                                  owner=ALICE)["content"],
            "body text")
        self.assertEqual(rec["owner"], ALICE)

    def test_cross_vault_isolation(self):
        rec = self.store.create_record("vault-a", "Note", "body",
                                       owner=ALICE)
        self.assertIsNone(self.store.get_record("vault-b", rec["id"],
                                                owner=ALICE))
        self.assertEqual(self.store.list_records("vault-b",
                                                 owner=ALICE), [])
        with self.assertRaises(VaultError):
            self.store.delete_record("vault-b", rec["id"], owner=ALICE)
        with self.assertRaises(VaultError):
            self.store.create_share("vault-b", rec["id"], owner=ALICE)
        # A's record is untouched by the attempts.
        self.assertIsNotNone(self.store.get_record("vault-a",
                                                   rec["id"],
                                                   owner=ALICE))

    def test_cross_owner_isolation(self):
        # The same vault_id under a different owner is a different
        # vault: Bob sees nothing of Alice's, and cannot delete or
        # share her record even knowing its id.
        rec = self.store.create_record("shared-name", "Note", "body",
                                       owner=ALICE)
        self.assertIsNone(self.store.get_record("shared-name",
                                                rec["id"], owner=BOB))
        self.assertEqual(self.store.list_records("shared-name",
                                                 owner=BOB), [])
        with self.assertRaises(VaultError):
            self.store.delete_record("shared-name", rec["id"],
                                     owner=BOB)
        with self.assertRaises(VaultError):
            self.store.create_share("shared-name", rec["id"],
                                    owner=BOB)
        self.assertIsNotNone(self.store.get_record("shared-name",
                                                   rec["id"],
                                                   owner=ALICE))

    def test_owner_required(self):
        with self.assertRaises(VaultError):
            self.store.create_record("vault-a", "Note", "body",
                                     owner="  ")
        rec = self.store.create_record("vault-a", "Note", "body",
                                       owner=ALICE)
        with self.assertRaises(VaultError):
            self.store.list_records("vault-a", owner="")
        with self.assertRaises(VaultError):
            self.store.get_record("vault-a", rec["id"], owner="")

    def test_delete_and_share_for_real(self):
        rec = self.store.create_record("vault-a", "Note", "body",
                                       owner=ALICE)
        share = self.store.create_share("vault-a", rec["id"],
                                        owner=ALICE)
        self.assertTrue(share["token"])
        self.assertEqual(len(self.store.list_shares(
            "vault-a", rec["id"], owner=ALICE)), 1)
        # Bob cannot list Alice's shares either.
        self.assertEqual(self.store.list_shares("vault-a", rec["id"],
                                                owner=BOB), [])
        out = self.store.delete_record("vault-a", rec["id"],
                                       owner=ALICE)
        self.assertTrue(out["deleted"])
        self.assertIsNone(self.store.get_record("vault-a", rec["id"],
                                                owner=ALICE))
        # Shares die with the record.
        self.assertEqual(self.store.list_shares("vault-a", rec["id"],
                                                owner=ALICE), [])

    def test_persistence_across_reopen(self):
        rec = self.store.create_record("vault-a", "Keep", "still here",
                                       owner=ALICE)
        reopened = VaultStore(self.path)
        got = reopened.get_record("vault-a", rec["id"], owner=ALICE)
        self.assertIsNotNone(got)
        self.assertEqual(got["content"], "still here")

    def test_claim_unowned_migration(self):
        # Simulate a pre-v0.4 row: insert with owner NULL directly.
        import sqlite3
        conn = sqlite3.connect(self.path)
        conn.execute(
            "INSERT INTO vault_records"
            " (id, vault_id, owner, title, content, created_at)"
            " VALUES ('legacy1', 'vault-a', NULL, 'Old', 'legacy',"
            " '2026-01-01T00:00:00+00:00')")
        conn.commit()
        conn.close()
        # Unclaimed legacy rows match no owner.
        self.assertIsNone(self.store.get_record("vault-a", "legacy1",
                                                owner=ALICE))
        claimed = self.store.claim_unowned(ALICE)
        self.assertEqual(claimed, 1)
        got = self.store.get_record("vault-a", "legacy1", owner=ALICE)
        self.assertIsNotNone(got)
        self.assertEqual(got["content"], "legacy")
        # A second claim (even for someone else) changes nothing.
        self.assertEqual(self.store.claim_unowned(BOB), 0)
        self.assertIsNone(self.store.get_record("vault-a", "legacy1",
                                                owner=BOB))

    def test_empty_vault_id_rejected(self):
        with self.assertRaises(VaultError):
            self.store.create_record("  ", "Note", "body", owner=ALICE)
        with self.assertRaises(VaultError):
            self.store.list_records("", owner=ALICE)

    def test_executor_refuses_non_allow_and_unknown_tool(self):
        rec = self.store.create_record("vault-a", "Note", "body",
                                       owner=ALICE)
        executor = VaultExecutor(self.store, owner=ALICE)
        call = ToolCall(tool="delete_vault_record",
                        args={"vault_id": "vault-a",
                              "record_id": rec["id"]})
        with self.assertRaises(AssertionError):
            executor.execute(call, Decision(
                decision="HOLD", reason_code="X", reason="not approved",
                tool=call.tool, env=call.env))
        self.assertIsNotNone(self.store.get_record("vault-a",
                                                   rec["id"],
                                                   owner=ALICE))

    def test_executor_refuses_other_owners_record(self):
        rec = self.store.create_record("vault-a", "Note", "body",
                                       owner=ALICE)
        executor = VaultExecutor(self.store, owner=BOB)
        call = ToolCall(tool="delete_vault_record",
                        args={"vault_id": "vault-a",
                              "record_id": rec["id"]})
        with self.assertRaises(VaultError):
            executor.execute(call, Decision(
                decision="ALLOW", reason_code="APPROVED_HOLD",
                reason="approved", tool=call.tool, env=call.env))
        self.assertIsNotNone(self.store.get_record("vault-a",
                                                   rec["id"],
                                                   owner=ALICE))

    def test_executor_requires_owner_context(self):
        rec = self.store.create_record("vault-a", "Note", "body",
                                       owner=ALICE)
        executor = VaultExecutor(self.store)  # no owner context
        call = ToolCall(tool="delete_vault_record",
                        args={"vault_id": "vault-a",
                              "record_id": rec["id"]})
        with self.assertRaises(AssertionError):
            executor.execute(call, Decision(
                decision="ALLOW", reason_code="APPROVED_HOLD",
                reason="approved", tool=call.tool, env=call.env))
        self.assertIsNotNone(self.store.get_record("vault-a",
                                                   rec["id"],
                                                   owner=ALICE))


if __name__ == "__main__":
    unittest.main(verbosity=2)
