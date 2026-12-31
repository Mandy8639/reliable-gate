"""Server-layer hardening (v0.5.1), in process, temp files only.
Run: python mcp/test_hardening.py"""
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
TMP = Path(tempfile.mkdtemp(prefix="rg-hardening-"))
PATHS = {f"RELIABLE_GATE_{k}_PATH": str(TMP / v) for k, v in {
    "HOLDS": "holds.json", "AUDIT": "audit.jsonl", "VAULT": "vault.db",
    "HOLD_OWNERS": "owners.json", "ACCOUNTS": "accounts.db"}.items()}
os.environ.update(PATHS, RELIABLE_GATE_LOCAL_DEV="1",
                  RELIABLE_GATE_MCP_HOST="127.0.0.1")
for k in ("RELIABLE_GATE_OWNER_USERNAME", "RELIABLE_GATE_OWNER_PASSWORD"):
    os.environ.pop(k, None)
sys.path.insert(0, str(HERE))
import server as S  # noqa: E402


def audit():
    return [json.loads(x) for x in open(S.AUDIT_PATH)]


class Hardening(unittest.TestCase):
    def setUp(self):
        self.user = f"u{id(self)}"
        p = mock.patch.object(S, "_current_subject", lambda: self.user)
        p.start()
        self.addCleanup(p.stop)

    def held(self, amount=1):
        return S.evaluate_tool_call("refund_payment", {"amount": amount})

    def test_other_users_hold_looks_exactly_like_a_missing_one(self):
        h = self.held()["hold_id"]
        self.user = "someone-else"
        for act in (lambda i: S.approve_or_decline_hold(i, "approve"),
                    lambda i: S.approve_or_decline_hold(i, "nonsense"),
                    S.resume_approved_hold):
            real, missing = act(h), act("0" * 16)
            self.assertEqual(json.dumps(real).replace(h, "ID"),
                             json.dumps(missing).replace("0" * 16, "ID"))

    def test_failed_execution_and_user_are_audited(self):
        rec = S.create_vault_record("v", "t")["record_id"]
        h = S.evaluate_tool_call("delete_vault_record", {
            "vault_id": "v", "record_id": rec})["hold_id"]
        S.approve_or_decline_hold(h, "approve")
        S._vault.delete_record("v", rec, owner=self.user)
        self.assertIn("error", S.resume_approved_hold(h))
        mine = [r for r in audit() if r.get("subject") == self.user]
        self.assertEqual([r.get("event") for r in mine], [
            None, "hold_created", "hold_approved", "hold_resume_requested",
            "hold_resume_failed"])
        self.assertTrue(all(r["hold_id"] == h for r in mine[1:]))

    def test_nothing_executes_if_the_audit_log_cannot_be_written(self):
        rec = S.create_vault_record("v", "t")["record_id"]
        h = S.evaluate_tool_call("delete_vault_record", {
            "vault_id": "v", "record_id": rec})["hold_id"]
        S.approve_or_decline_hold(h, "approve")
        with mock.patch.object(S._audit, "append", side_effect=OSError):
            with self.assertRaises(OSError):
                S.resume_approved_hold(h)
        self.assertIsNotNone(S._vault.get_record("v", rec, owner=self.user))
        self.assertEqual(S._holds.get(h).status, "APPROVED")

    def test_disk_full_on_approve_is_reported_and_changes_nothing(self):
        h = self.held()["hold_id"]
        with mock.patch("reliable_gate.resume.os.replace",
                        side_effect=OSError):
            out = S.approve_or_decline_hold(h, "approve")
        self.assertIn("error", out)
        self.assertEqual(out["status"], "HELD")
        self.assertIn("error", S.resume_approved_hold(h))

    def test_audit_failure_after_acting_still_reports_the_result(self):
        h = self.held(77)["hold_id"]
        S.approve_or_decline_hold(h, "approve")
        real = S._audit.append

        def append(record):
            if record.get("event") == "hold_resumed":
                raise OSError("disk full")
            real(record)
        with mock.patch.object(S._audit, "append", append):
            out = S.resume_approved_hold(h)
        self.assertEqual((out["status"], out["executions"]), ("EXECUTED", 1))
        self.assertIn("audit", out["warnings"][0])

    def test_database_error_in_an_action_is_recorded(self):
        rec = S.create_vault_record("v", "t")["record_id"]
        h = S.evaluate_tool_call("delete_vault_record", {
            "vault_id": "v", "record_id": rec})["hold_id"]
        S.approve_or_decline_hold(h, "approve")
        with mock.patch.object(S.DispatchExecutor, "execute",
                               side_effect=sqlite3.OperationalError("full")):
            out = S.resume_approved_hold(h)
        self.assertIn("may have run", out["error"])
        self.assertEqual(out["status"], "EXECUTING")
        self.assertEqual(audit()[-1]["event"], "hold_resume_failed")

    def test_hold_is_never_saved_without_its_owner(self):
        with mock.patch.object(S._owners, "_persist", side_effect=OSError):
            with self.assertRaises(OSError):
                self.held(78)
        self.assertEqual([i for i in S._holds.ids()
                          if S._owners.get(i) is None], [])
        self.assertEqual(self.held(78)["hold_status"], "HELD")

    def test_repeated_decisions_cannot_fill_the_log(self):
        h = self.held(79)["hold_id"]
        before = len(audit())
        with mock.patch.object(S, "_event_bytes", S.DailyBudget(20_000),
                               create=True):
            for _ in range(60):
                S.approve_or_decline_hold(h, "approve")
            for _ in range(60):
                out = S.resume_approved_hold(h)
        self.assertLess(len(audit()) - before, 45)
        self.assertIn("daily", out["error"])
        self.assertEqual(out["executions"], 0)
        self.assertEqual(S.resume_approved_hold(h)["executions"], 1)

    def test_approval_is_reported_when_the_audit_write_fails(self):
        h = self.held(80)["hold_id"]
        with mock.patch.object(S._audit, "append", side_effect=OSError):
            out = S.approve_or_decline_hold(h, "approve")
        self.assertEqual(out["status"], "APPROVED")
        self.assertIn("audit", out["warnings"][0])

    def test_oversized_call_is_refused_and_not_stored(self):
        self.held()
        before = os.path.getsize(S.AUDIT_PATH)
        out = S.evaluate_tool_call("refund_payment", {"x": "a" * 20_000})
        self.assertEqual((out["decision"], out["reason_code"]),
                         ("BLOCK", "CALL_TOO_LARGE"))
        self.assertEqual(os.path.getsize(S.AUDIT_PATH), before)

    def test_evaluation_rate_limit_is_per_account(self):
        lim = S.RateLimiter(limit=3, window_seconds=60)
        with mock.patch.object(S, "_evaluation_limit", lim):
            got = [S.evaluate_tool_call("read_file", {"path": "a"})
                   ["decision"] for _ in range(4)]
            self.assertEqual(got, ["ALLOW"] * 3 + ["BLOCK"])
            self.user = "other"
            self.assertEqual(S.evaluate_tool_call(
                "read_file", {"path": "a"})["decision"], "ALLOW")

    def test_one_account_cannot_fill_the_volume(self):
        size = lambda: sum(f.stat().st_size for f in TMP.iterdir())  # noqa
        start = size()
        with mock.patch.object(S, "_daily_bytes", S.DailyBudget(200_000)), \
                mock.patch.object(S, "_evaluation_limit",
                                  S.RateLimiter(10**6, 60)):
            out = [S.evaluate_tool_call("refund_payment", {
                "n": i, "x": "a" * 15_000}) for i in range(40)]
        self.assertEqual(out[-1]["reason_code"], "DAILY_LIMIT")
        self.assertLess(size() - start, 260_000)

    def test_full_volume_stops_new_work_but_not_decisions(self):
        h = self.held()["hold_id"]
        with mock.patch.object(S, "disk_used_fraction", lambda p: 0.95):
            self.assertEqual(self.held(2)["reason_code"], "STORAGE_FULL")
            self.assertIn("error", S.create_vault_record("v", "t"))
            self.assertEqual(S.approve_or_decline_hold(h, "decline")
                             ["status"], "DECLINED")

    def test_quota_counts_only_unfinished_holds(self):
        with mock.patch.object(S, "MAX_HOLDS_PER_USER", 3), \
                mock.patch.object(S, "MAX_FINISHED_HOLDS_PER_USER", 5), \
                mock.patch.object(S, "_evaluation_limit",
                                  S.RateLimiter(10**6, 60)):
            first = None
            for i in range(80):
                h = self.held(i)["hold_id"]
                self.assertIsNotNone(h, i)
                first = first or h
                S.approve_or_decline_hold(h, "decline")
            self.assertLess(len(S._owners.holds_of(self.user)), 60)
            self.assertNotIn(first, S._holds.ids())
            self.assertEqual(S.resume_approved_hold(first)["status"],
                             "UNKNOWN")
            for i in range(100, 103):
                self.assertIsNotNone(self.held(i)["hold_id"])
            full = self.held(200)
            self.assertIsNone(full["hold_id"])
            self.assertIn("Hold limit", full["error"])

    def test_unknown_context_key_warns_but_keeps_the_verdict(self):
        plain = S.evaluate_tool_call("read_file", {"path": "a"})
        odd = S.evaluate_tool_call("read_file", {"path": "a"},
                                   context={"code_freez": True})
        self.assertEqual(plain["decision"], odd["decision"])
        self.assertIn("code_freez", odd["warnings"][0])
        self.assertNotIn("warnings", plain)

    def test_version_is_the_servers_own(self):
        self.assertEqual(S.mcp._mcp_server.version, S.SERVER_VERSION)

    def start(self, **env):
        e = {k: v for k, v in os.environ.items()
             if k != "RELIABLE_GATE_LOCAL_DEV"}
        d = tempfile.mkdtemp()
        e.update({k: f"{d}/{Path(v).name}" for k, v in PATHS.items()})
        e.update(env)
        return subprocess.run([sys.executable, "-B", "-c", "import server"],
                              cwd=HERE, env=e, capture_output=True, text=True)

    def test_refuses_to_start_without_sign_in(self):
        for env in ({}, {"RELIABLE_GATE_OWNER_USERNAME": "o"},
                    {"RELIABLE_GATE_OWNER_USERNAME": "o",
                     "RELIABLE_GATE_LOCAL_DEV": "1"},
                    {"RELIABLE_GATE_LOCAL_DEV": "1",
                     "RELIABLE_GATE_MCP_HOST": "0.0.0.0"}):
            p = self.start(**env)
            self.assertNotEqual(p.returncode, 0, env)
            self.assertIn("Refusing to start", p.stderr)
        self.assertEqual(self.start(RELIABLE_GATE_LOCAL_DEV="1").returncode, 0)
        self.assertEqual(self.start(
            RELIABLE_GATE_OWNER_USERNAME="o",
            RELIABLE_GATE_OWNER_PASSWORD="test-only-password").returncode, 0)


if __name__ == "__main__":
    unittest.main()
