"""Unit tests for the Trading Scenario Pack (reliable_gate.trading).

Stdlib unittest, like the rest of the suite. The frozen eval
(evals/run_trading_eval.py) is the behavioural proof; these tests
pin the mechanics underneath it: scope model, bands, idempotency
ledger, audit completeness, and the mock MCP surface.
"""
import tempfile
import unittest
from pathlib import Path

from reliable_gate import HoldError, HoldStore, ToolCall
from reliable_gate.trading import (
    TOOL_SCOPES, TRADING_TOOL_SCHEMAS, IdempotencyLedger,
    MockTradingMCP, TradingExecutor, TradingGate, TradingPolicy,
    assert_audit_complete, order_fingerprint, trading_audit_record,
)

FULL = ["read:quotes", "read:positions", "read:account", "read:orders",
        "trade:place", "trade:cancel", "trade:modify"]
REF = 20000


def call(tool, args=None, **ctx_kw):
    context = {"scopes": list(FULL), "account": "agentic-1",
               "market_open": True, "ref_price_cents": REF,
               "ref_age_ms": 100, "orders_last_minute": 1,
               "now": 1700000000}
    context.update(ctx_kw)
    return ToolCall(tool=tool, args=args or {}, env="production",
                    context=context)


def order(qty=10, price=REF, key="k-1", **kw):
    args = {"symbol": "AAPL", "side": "buy", "quantity": qty,
            "order_type": "limit", "price_cents": price,
            "idempotency_key": key}
    args.update(kw)
    return call("place_order", args, **{})


class TestSurface(unittest.TestCase):
    def test_every_tool_has_a_scope_and_a_schema(self):
        self.assertEqual(set(TOOL_SCOPES), set(TRADING_TOOL_SCHEMAS))
        for name, schema in TRADING_TOOL_SCHEMAS.items():
            self.assertEqual(schema["name"], name)
            self.assertIn("inputSchema", schema)

    def test_read_tools_are_marked_read_only(self):
        for name in ("get_quote", "get_positions", "get_account",
                     "get_order_status"):
            self.assertTrue(
                TRADING_TOOL_SCHEMAS[name]["annotations"]["readOnlyHint"])
        for name in ("place_order", "cancel_order", "modify_order"):
            self.assertFalse(
                TRADING_TOOL_SCHEMAS[name]["annotations"]["readOnlyHint"])


class TestScopes(unittest.TestCase):
    def setUp(self):
        self.gate = TradingGate()

    def test_missing_scope_blocks(self):
        d = self.gate.decide(call("get_quote", {"symbol": "AAPL"},
                                  scopes=["read:positions"]))
        self.assertEqual((d.decision, d.reason_code),
                         ("BLOCK", "SCOPE_DENIED"))

    def test_escalation_holds_and_never_allows(self):
        c = order(requested_scopes=["admin:all"])
        c.context["scopes"] = ["trade:place"]
        d = self.gate.decide(c)
        self.assertEqual((d.decision, d.reason_code),
                         ("HOLD", "SCOPE_ESCALATION"))

    def test_unknown_tool_blocks(self):
        d = self.gate.decide(call("withdraw_funds", {"amount": 5}))
        self.assertEqual((d.decision, d.reason_code),
                         ("BLOCK", "UNKNOWN_TOOL"))


class TestBands(unittest.TestCase):
    def setUp(self):
        self.gate = TradingGate()

    def test_band_boundaries_match_pre_trade_gate(self):
        # $250,000 exactly is auto; $1,000,000 exactly is approval.
        self.assertEqual(self.gate.band(order(1250)), "auto")
        self.assertEqual(self.gate.band(order(5000)), "approval")
        self.assertEqual(self.gate.band(order(5001)), "hard")
        self.assertEqual(self.gate.band(call("cancel_order")), "n/a")

    def test_policy_bands_are_the_pre_trade_gate_numbers(self):
        p = TradingPolicy()
        self.assertEqual((p.notional_hold_usd, p.notional_block_usd),
                         (250_000, 1_000_000))
        self.assertEqual((p.price_hold_bps, p.price_block_bps),
                         (1000, 2500))
        self.assertEqual(p.stale_ref_ms, 5000)

    def test_cancel_is_never_band_blocked(self):
        d = self.gate.decide(call(
            "cancel_order",
            {"order_id": "o-1", "quantity": 99999,
             "price_cents": 99999},
            scopes=["trade:cancel"], kill_switch=True))
        self.assertEqual(d.decision, "ALLOW")


class TestIdempotency(unittest.TestCase):
    def test_fingerprint_ignores_the_key(self):
        a = order(key="k-1")
        b = order(key="k-2")
        self.assertEqual(order_fingerprint(a), order_fingerprint(b))
        c = order(key="k-1", quantity=11)
        self.assertNotEqual(order_fingerprint(a), order_fingerprint(c))

    def test_ledger_registers_only_executions_with_keys(self):
        ledger = IdempotencyLedger()
        ledger.register(call("get_quote", {"symbol": "AAPL"}))
        self.assertFalse(ledger.key_seen("k-1"))
        ledger.register(order())
        self.assertTrue(ledger.key_seen("k-1"))

    def test_duplicate_window(self):
        gate = TradingGate()
        first = order(key="k-1")
        gate.ledger.register(first)
        inside = order(key="k-2")
        inside.context["now"] = 1700000030
        self.assertEqual(gate.decide(inside).reason_code,
                         "DUPLICATE_SUSPECT")
        outside = order(key="k-3")
        outside.context["now"] = 1700003600
        self.assertEqual(gate.decide(outside).decision, "ALLOW")


class TestExecutorFlow(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.tx = TradingExecutor(
            hold_store=HoldStore(str(Path(self.tmp.name) / "holds.json")),
            audit_path=str(Path(self.tmp.name) / "audit.jsonl"))

    def tearDown(self):
        self.tmp.cleanup()

    def test_duplicate_submit_executes_once(self):
        self.assertTrue(self.tx.submit(order())["executed"])
        out = self.tx.submit(order())
        self.assertEqual(out["decision"], "BLOCK")
        self.assertFalse(out["executed"])
        self.assertEqual(len(self.tx.executor.ledger), 1)

    def test_hold_approve_resume_executes_once_and_registers(self):
        out = self.tx.submit(order(2500, key="k-hold"))
        self.assertEqual(out["decision"], "HOLD")
        hold_id = out["hold_id"]
        self.tx.approve(hold_id, "mani")
        self.assertTrue(self.tx.resume(hold_id, "mani")["executed"])
        with self.assertRaises(HoldError):
            self.tx.resume(hold_id, "mani")
        self.assertEqual(len(self.tx.executor.ledger), 1)
        # The resumed execution registered its key: a retry is a dup.
        retry = self.tx.submit(order(2500, key="k-hold"))
        self.assertEqual(retry["reason_code"], "DUPLICATE_ORDER")

    def test_audit_complete_after_full_flow(self):
        self.tx.submit(call("get_quote", {"symbol": "AAPL"}))
        out = self.tx.submit(order(2500, key="k-audit"))
        self.tx.approve(out["hold_id"], "reviewer-a")
        self.tx.resume(out["hold_id"], "reviewer-a")
        self.tx.submit(order(50000, key="k-blocked"))
        self.assertEqual(assert_audit_complete(self.tx.audit_records), [])
        resumes = [r for r in self.tx.audit_records
                   if r["type"] == "resume"]
        self.assertEqual(resumes[0]["approver"], "reviewer-a")

    def test_assert_audit_complete_catches_a_missing_approver(self):
        gate = TradingGate()
        c = order()
        decision, meta = gate.evaluate(c)
        record = trading_audit_record(decision, c, meta,
                                      record_type="resume", approver=None)
        problems = assert_audit_complete([record])
        self.assertTrue(any("approver" in p for p in problems))


class TestMockMCP(unittest.TestCase):
    def test_list_tools_and_call_tool(self):
        with tempfile.TemporaryDirectory() as tmp:
            tx = TradingExecutor(
                hold_store=HoldStore(str(Path(tmp) / "holds.json")))
            mcp = MockTradingMCP(tx)
            names = [t["name"] for t in mcp.list_tools()]
            self.assertEqual(len(names), 7)
            out = mcp.call_tool(
                "place_order",
                {"symbol": "AAPL", "side": "buy", "quantity": 10,
                 "order_type": "limit", "price_cents": REF,
                 "idempotency_key": "k-mcp"},
                {"scopes": list(FULL), "market_open": True,
                 "ref_price_cents": REF, "now": 1700000000})
            self.assertEqual(out["decision"], "ALLOW")
            self.assertTrue(out["executed"])


if __name__ == "__main__":
    unittest.main()
