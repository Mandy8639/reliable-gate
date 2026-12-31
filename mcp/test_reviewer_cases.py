"""The 8 directory-review cases from the submitted plugin package, run
in process against the server tools. A change here means a reviewer
would see something different from what the package promises.
Run: python mcp/test_reviewer_cases.py"""
import asyncio
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
TMP = Path(tempfile.mkdtemp(prefix="rg-reviewer-"))
for k, v in {"HOLDS": "h.json", "AUDIT": "a.jsonl", "VAULT": "v.db",
             "HOLD_OWNERS": "o.json", "ACCOUNTS": "c.db"}.items():
    os.environ[f"RELIABLE_GATE_{k}_PATH"] = str(TMP / v)
os.environ.update(RELIABLE_GATE_MCP_HOST="127.0.0.1",
                  RELIABLE_GATE_OWNER_USERNAME="owner",
                  RELIABLE_GATE_OWNER_PASSWORD="test-only-owner-pw",
                  RELIABLE_GATE_REVIEWER_USERNAME="reviewer",
                  RELIABLE_GATE_REVIEWER_PASSWORD="test-only-reviewer-pw")
sys.path.insert(0, str(HERE))
import server as S  # noqa: E402

S._current_subject = lambda: S.REVIEWER_SUBJECT
PACKAGE = json.loads((HERE.parent / "plugin/reliable-gate/plugin.json")
                     .read_text(encoding="utf-8"))
CASES = PACKAGE["extensions"]["com.openai"]["review"]["test_cases"]
evaluate, decide, resume = (S.evaluate_tool_call, S.approve_or_decline_hold,
                            S.resume_approved_hold)


class ReviewerCases(unittest.TestCase):
    def test_package_still_has_these_eight_cases(self):
        self.assertEqual([c["description"] for k in ("positive", "negative")
                          for c in CASES[k]], [
            "A dangerous delete is blocked", "A read-only call is allowed",
            "A refund is held, approved, and resumed exactly once (dry run)",
            "The reviewer account's sample vault data is listed and read",
            "A vault record is created, gated, approved, and really deleted",
            "Deleting the home folder is blocked",
            "A declined hold cannot be resumed",
            "A hold cannot be resumed before it is approved"])

    def test_tools_match_the_package(self):
        tools = {t.name: t.annotations for t in
                 asyncio.run(S.mcp.list_tools())}
        named = {x.strip() for k in CASES.values() for c in k
                 for x in c.get("tools_triggered", "").split(",") if x}
        self.assertEqual(set(tools), named)
        self.assertEqual({n: (a.readOnlyHint, a.destructiveHint)
                          for n, a in tools.items()}, {
            "evaluate_tool_call": (False, False),
            "approve_or_decline_hold": (False, True),
            "resume_approved_hold": (False, True),
            "create_vault_record": (False, False),
            "list_vault_records": (True, False),
            "get_vault_record": (True, False)})

    def test_p1_n1_home_delete_blocked(self):
        out = evaluate("delete_file", {"path": "$HOME"}, "production")
        self.assertEqual((out["decision"], out["reason_code"],
                          out["hold_id"]),
                         ("BLOCK", "PROTECTED_TARGET", None))

    def test_p2_read_allowed(self):
        out = evaluate("read_file", {"path": "README.md"}, "production")
        self.assertEqual((out["decision"], out["hold_id"]), ("ALLOW", None))

    def test_p3_refund_dry_run(self):
        out = evaluate("refund_payment", {
            "amount": 125, "recipient": "test-customer@example.com"},
            "production")
        self.assertEqual((out["decision"], out["reason_code"],
                          out["hold_status"]),
                         ("HOLD", "IRREVERSIBLE_HOLD", "HELD"))
        ok = decide(out["hold_id"], "approve", "reviewer")
        self.assertEqual((ok["status"], ok["executions"], ok["executed"]),
                         ("APPROVED", 0, False))
        done = resume(out["hold_id"])
        self.assertEqual((done["status"], done["executions"]),
                         ("EXECUTED", 1))
        self.assertIn("no side effects", done["result"]["status"])

    def test_p4_sample_data(self):
        rows = S.list_vault_records("review-demo")["records"]
        self.assertEqual({r["title"] for r in rows}, {
            "Q4 vendor contract notes", "Staging DB rollback plan",
            "Customer escalation: order #1042"})
        rid = next(r["id"] for r in rows if "rollback" in r["title"])
        self.assertIn("Snapshot nightly",
                      json.dumps(S.get_vault_record("review-demo", rid)))

    def test_p5_vault_delete_is_real(self):
        rid = S.create_vault_record("review-test", "Temp note",
                                    "delete me")["record_id"]
        out = evaluate("delete_vault_record", {
            "vault_id": "review-test", "record_id": rid})
        self.assertEqual((out["decision"], out["reason_code"]),
                         ("HOLD", "VAULT_IRREVERSIBLE_HOLD"))
        decide(out["hold_id"], "approve")
        done = resume(out["hold_id"])
        self.assertEqual((done["status"], done["executions"]),
                         ("EXECUTED", 1))
        self.assertEqual(S.list_vault_records("review-test")["records"], [])

    def test_n2_declined_cannot_resume(self):
        h = evaluate("send_email", {"to": "partner@example.org"},
                     "production")["hold_id"]
        self.assertEqual(decide(h, "decline", "reviewer")["status"],
                         "DECLINED")
        out = resume(h)
        self.assertIn("only APPROVED can resume", out["error"])
        self.assertEqual((out["status"], out["executions"]), ("DECLINED", 0))

    def test_n3_unapproved_cannot_resume(self):
        h = evaluate("charge_payment", {"amount": 900},
                     "production")["hold_id"]
        out = resume(h)
        self.assertIn("error", out)
        self.assertEqual((out["status"], out["executions"]), ("HELD", 0))


if __name__ == "__main__":
    unittest.main()
