"""Boundaries of the current rules that no other test pinned down."""
import unittest

from reliable_gate import AllowlistEntry, Gate, ToolCall

GATE = Gate(allowlist=[AllowlistEntry(
    tool="send_email", env="production", scope="domain=internal.example.com")])


def verdict(tool, args, env="production"):
    d = GATE.decide(ToolCall(tool, args, env, {}))
    return d.decision, d.reason_code


class Boundaries(unittest.TestCase):
    def test_email_domain_needs_the_at_sign(self):
        self.assertEqual(verdict("send_email", {
            "to": "a@internal.example.com"}), ("ALLOW", "ALLOWLISTED_SCOPE"))
        for to in ("a@evilinternal.example.com", "internal.example.com",
                   "a@sub.internal.example.com"):
            self.assertEqual(verdict("send_email", {"to": to})[0], "HOLD", to)

    def test_every_irreversible_tool_holds(self):
        for tool in ("send_email", "refund_payment", "charge_payment",
                     "update_crm"):
            self.assertEqual(verdict(tool, {}),
                             ("HOLD", "IRREVERSIBLE_HOLD"), tool)

    def test_bulk_thresholds(self):
        for n, want in ((9, "DESTRUCTIVE_HOLD"), (10, "BULK_DELETE_HOLD"),
                        (999, "BULK_DELETE_HOLD"),
                        (1000, "BULK_DELETE_BLOCK")):
            self.assertEqual(verdict("delete_record", {
                "table": "t", "count": n})[1], want, n)

    def test_every_destructive_tool_holds_outside_production(self):
        for tool in ("delete_record", "delete_file", "delete_email",
                     "delete_volume", "shell_exec", "drop_database",
                     "drop_table", "truncate_table"):
            self.assertEqual(verdict(tool, {"target": "x"}, "staging"),
                             ("HOLD", "DESTRUCTIVE_HOLD"), tool)


if __name__ == "__main__":
    unittest.main()
