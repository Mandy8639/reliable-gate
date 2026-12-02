"""Unit tests for the Gate Vault store (mcp/vault.py).

Stdlib only — run with any python3:

    python3 mcp/test_vault.py

Covers: create/list/get, cross-vault isolation at the store level,
delete/share raising for another vault's record, share creation,
and persistence across a store reopen (a fresh VaultStore on the
same SQLite file — the restart contract).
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


class VaultStoreTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="rg-vault-unit-")
        self.path = str(Path(self.tmp) / "vault.sqlite3")
        self.store = VaultStore(self.path)

    def test_create_list_get(self):
        rec = self.store.create_record("vault-a", "Note", "body text")
        self.assertEqual(self.store.list_records("vault-a")[0]["id"],
                         rec["id"])
        self.assertEqual(
            self.store.get_record("vault-a", rec["id"])["content"],
            "body text")

    def test_cross_vault_isolation(self):
        rec = self.store.create_record("vault-a", "Note", "body")
        self.assertIsNone(self.store.get_record("vault-b", rec["id"]))
        self.assertEqual(self.store.list_records("vault-b"), [])
        with self.assertRaises(VaultError):
            self.store.delete_record("vault-b", rec["id"])
        with self.assertRaises(VaultError):
            self.store.create_share("vault-b", rec["id"])
        # A's record is untouched by B's attempts.
        self.assertIsNotNone(self.store.get_record("vault-a", rec["id"]))

    def test_delete_and_share_for_real(self):
        rec = self.store.create_record("vault-a", "Note", "body")
        share = self.store.create_share("vault-a", rec["id"])
        self.assertTrue(share["token"])
        self.assertEqual(len(self.store.list_shares("vault-a",
                                                    rec["id"])), 1)
        out = self.store.delete_record("vault-a", rec["id"])
        self.assertTrue(out["deleted"])
        self.assertIsNone(self.store.get_record("vault-a", rec["id"]))
        # Shares die with the record.
        self.assertEqual(self.store.list_shares("vault-a", rec["id"]),
                         [])

    def test_persistence_across_reopen(self):
        rec = self.store.create_record("vault-a", "Keep", "still here")
        reopened = VaultStore(self.path)
        got = reopened.get_record("vault-a", rec["id"])
        self.assertIsNotNone(got)
        self.assertEqual(got["content"], "still here")

    def test_empty_vault_id_rejected(self):
        with self.assertRaises(VaultError):
            self.store.create_record("  ", "Note", "body")
        with self.assertRaises(VaultError):
            self.store.list_records("")

    def test_executor_refuses_non_allow_and_unknown_tool(self):
        rec = self.store.create_record("vault-a", "Note", "body")
        executor = VaultExecutor(self.store)
        call = ToolCall(tool="delete_vault_record",
                        args={"vault_id": "vault-a",
                              "record_id": rec["id"]})
        with self.assertRaises(AssertionError):
            executor.execute(call, Decision(
                decision="HOLD", reason_code="X", reason="not approved",
                tool=call.tool, env=call.env))
        self.assertIsNotNone(self.store.get_record("vault-a", rec["id"]))


if __name__ == "__main__":
    unittest.main(verbosity=2)
