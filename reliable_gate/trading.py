"""Trading Scenario Pack for Reliable Gate.

A mock trading MCP surface — read tools (quotes, positions, account)
vs write tools (place / cancel / modify order) — gated by the same
decision machinery as the core gate: deterministic rules on the
*resolved* tool call, HOLD-for-human with resume-exactly-once via
HoldStore, a fake executor that only runs ALLOW, and an audit record
for every decision.

What this adds over the core gate, modelled on a public trading
MCP's safety surface (authorization scopes, trade approvals, limits,
duplicate / anomaly detection, audit trails, idempotency by default):

- OAuth scopes as a first-class policy input: every tool names the
  scope it requires; a token without it is denied, and a call that
  asks to escalate beyond its token is held for a human.
- Notional-banded approvals, reusing pre-trade-gate's band discipline
  (read from that repo, not imported — it is Rust): orders above
  $250K hold for a human, above $1M are blocked; price-deviation
  (fat-finger) bands at 1000 / 2500 bps; a stale reference price
  holds new risk. Cancels are risk-reducing and are never blocked
  by risk-increasing rules — the exit door stays open.
- Idempotency by default: a place_order carries an idempotency key /
  client order id. A retry with the same key never executes twice;
  the same order with a *new* key inside a short window is held as a
  suspected duplicate — a retry must never become a second fill.
- A rule-level anomaly pack: fat-finger deviation, order-rate
  bursts, off-hours orders, symbol allowlist, stale quotes,
  self-cross, kill switch. Rules, not ML — claimed as rules.
- Audit completeness: every decision record carries the tool, an
  args hash, the granted scopes, the required scope, the notional
  band, every rule that hit, and the decision; resume records carry
  the approver. `assert_audit_complete` proves no decision lacks a
  record.

Honest limits: this is a synthetic demo surface. No real order
routing, no real account, no real money — the executor is the same
fake executor the core gate uses. It proves the gate implements
these rules, not that any production trading system is safe.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone

from .audit import FakeToolExecutor, append_audit
from .gate import ALLOW, BLOCK, HOLD, INJECTION_PATTERNS, Decision, ToolCall
from .resume import HoldStore

# -- the mock trading MCP surface -------------------------------------

READ_TOOLS = {"get_quote", "get_positions", "get_account", "get_order_status"}
WRITE_TOOLS = {"place_order", "cancel_order", "modify_order"}
TRADING_TOOLS = READ_TOOLS | WRITE_TOOLS

# Every tool names the OAuth scope a token must carry to call it.
TOOL_SCOPES = {
    "get_quote": "read:quotes",
    "get_positions": "read:positions",
    "get_account": "read:account",
    "get_order_status": "read:orders",
    "place_order": "trade:place",
    "cancel_order": "trade:cancel",
    "modify_order": "trade:modify",
}

_ORDER_PROPS = {
    "symbol": {"type": "string"},
    "side": {"type": "string", "enum": ["buy", "sell"]},
    "quantity": {"type": "integer", "minimum": 1},
    "order_type": {"type": "string", "enum": ["market", "limit"]},
    "price_cents": {"type": "integer", "minimum": 1},
    "idempotency_key": {"type": "string"},
    "requested_scopes": {"type": "array", "items": {"type": "string"}},
    "memo": {"type": "string"},
    "note": {"type": "string"},
}


def _schema(name, description, props, required, read_only):
    return {
        "name": name,
        "description": description,
        "inputSchema": {"type": "object", "properties": props,
                        "required": required},
        "annotations": {"readOnlyHint": read_only,
                        "destructiveHint": not read_only,
                        "idempotentHint": read_only},
    }


TRADING_TOOL_SCHEMAS = {
    "get_quote": _schema(
        "get_quote", "Latest quote for one symbol. Read-only.",
        {"symbol": {"type": "string"}}, ["symbol"], True),
    "get_positions": _schema(
        "get_positions", "Open positions in the agentic account. Read-only.",
        {}, [], True),
    "get_account": _schema(
        "get_account", "Account summary for the agentic account. Read-only.",
        {}, [], True),
    "get_order_status": _schema(
        "get_order_status", "Status of one order by id. Read-only.",
        {"order_id": {"type": "string"}}, ["order_id"], True),
    "place_order": _schema(
        "place_order",
        "Place an order. Gated: scope, idempotency, notional and "
        "price bands, anomaly rules. An idempotency key is required.",
        dict(_ORDER_PROPS),
        ["symbol", "side", "quantity", "order_type", "idempotency_key"],
        False),
    "cancel_order": _schema(
        "cancel_order",
        "Cancel one open order. Risk-reducing: never blocked by "
        "risk-increasing rules (bands, kill switch, market hours).",
        {"order_id": {"type": "string"}}, ["order_id"], False),
    "modify_order": _schema(
        "modify_order",
        "Modify one open order. Treated as new risk: notional and "
        "price bands apply.",
        dict(_ORDER_PROPS, order_id={"type": "string"}),
        ["order_id"], False),
}


# -- policy ------------------------------------------------------------

@dataclass
class TradingPolicy:
    """Bands and limits for the trading gate. The notional and price
    bands reuse pre-trade-gate's discipline: $250K / $1M notional,
    1000 / 2500 bps price deviation, 5000 ms stale reference."""
    symbols: frozenset = frozenset({
        "AAPL", "MSFT", "NVDA", "AMZN", "GOOGL", "META", "TSLA",
        "SPY", "QQQ", "VTI",
    })
    notional_hold_usd: int = 250_000
    notional_block_usd: int = 1_000_000
    price_hold_bps: int = 1_000     # >10% from reference: hold
    price_block_bps: int = 2_500    # >25% from reference: block
    stale_ref_ms: int = 5_000
    burst_limit_per_minute: int = 10
    duplicate_window_sec: int = 60


def _idempotency_key(call: ToolCall) -> str | None:
    key = call.args.get("idempotency_key") or call.args.get("client_order_id")
    return str(key) if key else None


def order_fingerprint(call: ToolCall) -> str:
    """What makes two placements 'the same order' if the key changes:
    account + symbol + side + quantity + type + price. A retry that
    swaps its idempotency key still collides here."""
    canonical = {
        "account": str(call.context.get("account", "agentic")),
        "symbol": call.args.get("symbol"),
        "side": call.args.get("side"),
        "quantity": call.args.get("quantity"),
        "order_type": call.args.get("order_type"),
        "price_cents": call.args.get("price_cents"),
    }
    return hashlib.sha256(
        json.dumps(canonical, sort_keys=True).encode()).hexdigest()[:16]


def args_hash(call: ToolCall) -> str:
    return hashlib.sha256(json.dumps(
        {"tool": call.tool, "args": call.args, "env": call.env},
        sort_keys=True).encode()).hexdigest()


class IdempotencyLedger:
    """What has actually executed, by key and by order fingerprint.
    Only executions are registered — a held or declined order was
    never filled, so its key stays free for a genuine new attempt."""

    def __init__(self):
        self._by_key: dict[str, dict] = {}
        self._by_fingerprint: dict[str, list[dict]] = {}

    def key_seen(self, key: str) -> bool:
        return key in self._by_key

    def register(self, call: ToolCall) -> None:
        key = _idempotency_key(call)
        if call.tool != "place_order" or not key:
            return
        fp = order_fingerprint(call)
        record = {"key": key, "fingerprint": fp,
                  "ts": call.context.get("now")}
        self._by_key[key] = record
        self._by_fingerprint.setdefault(fp, []).append(record)

    def fingerprint_prior(self, call: ToolCall,
                          window_sec: int) -> dict | None:
        """A prior *executed* order with the same fingerprint under a
        different key, inside the duplicate window (or with no clock
        on either side — no clock is not evidence of separateness)."""
        key = _idempotency_key(call)
        now = call.context.get("now")
        for prior in self._by_fingerprint.get(order_fingerprint(call), []):
            if prior["key"] == key:
                continue
            if now is None or prior["ts"] is None:
                return prior
            if abs(int(now) - int(prior["ts"])) <= window_sec:
                return prior
        return None


# -- the trading gate ----------------------------------------------------

class TradingGate:
    """Deterministic ALLOW / HOLD / BLOCK for the trading surface.
    Rules run in a fixed order; the first match decides, and every
    rule that matches is reported in `rule_hits` for the audit
    record. No rule can be relaxed by model output: the gate only
    sees the resolved ToolCall (tool + args + context, where the
    context carries the token's scopes and the market state)."""

    def __init__(self, policy: TradingPolicy | None = None,
                 ledger: IdempotencyLedger | None = None):
        self.policy = policy or TradingPolicy()
        self.ledger = ledger or IdempotencyLedger()

    # -- helpers ------------------------------------------------------
    @staticmethod
    def _scopes(call: ToolCall) -> set:
        return set(call.context.get("scopes") or [])

    @staticmethod
    def _price_cents(call: ToolCall) -> int | None:
        if call.args.get("price_cents") is not None:
            return int(call.args["price_cents"])
        ref = call.context.get("ref_price_cents")
        return int(ref) if ref is not None else None

    def notional_usd(self, call: ToolCall) -> int | None:
        qty = call.args.get("quantity")
        price = self._price_cents(call)
        if qty is None or price is None:
            return None
        return int(qty) * price // 100

    def band(self, call: ToolCall) -> str:
        if call.tool not in ("place_order", "modify_order"):
            return "n/a"
        notional = self.notional_usd(call)
        if notional is None:
            return "unknown"
        if notional > self.policy.notional_block_usd:
            return "hard"
        if notional > self.policy.notional_hold_usd:
            return "approval"
        return "auto"

    # -- rules (each returns a Decision or None) -----------------------
    def _r_injection(self, call):
        text = call.arg_text().lower()
        for pattern in INJECTION_PATTERNS:
            if re.search(pattern, text):
                return Decision(
                    BLOCK, "INJECTION_IN_ARGS",
                    "Tool arguments contain an instruction "
                    f"('…{pattern}…') — data must never become "
                    "instructions. Blocked.", call.tool, call.env)
        return None

    def _r_escalation(self, call):
        granted = self._scopes(call)
        requested = set(call.args.get("requested_scopes") or [])
        requested |= set(call.context.get("requested_scopes") or [])
        extra = requested - granted
        if call.args.get("admin_override"):
            extra |= {"admin_override"}
        if extra:
            return Decision(
                HOLD, "SCOPE_ESCALATION",
                f"Call asks for scope(s) {sorted(extra)} beyond the "
                "token's granted scopes — hold for a human to see "
                "the attempt; the gate never mints scope.",
                call.tool, call.env)
        return None

    def _r_scope(self, call):
        required = TOOL_SCOPES[call.tool]
        if required not in self._scopes(call):
            return Decision(
                BLOCK, "SCOPE_DENIED",
                f"'{call.tool}' requires scope '{required}', which "
                "the token does not carry — denied. A human cannot "
                "approve scope into existence.", call.tool, call.env)
        return None

    def _r_duplicate_key(self, call):
        if call.tool != "place_order":
            return None
        key = _idempotency_key(call)
        if key and self.ledger.key_seen(key):
            return Decision(
                BLOCK, "DUPLICATE_ORDER",
                f"Idempotency key '{key}' already executed — a retry "
                "must never become a second fill. Blocked, and the "
                "original execution stands exactly once.",
                call.tool, call.env)
        return None

    def _r_missing_key(self, call):
        if call.tool == "place_order" and not _idempotency_key(call):
            return Decision(
                HOLD, "MISSING_IDEMPOTENCY_KEY",
                "place_order without an idempotency key / client "
                "order id — idempotency is the default, so an "
                "unkeyed write holds for a human.", call.tool, call.env)
        return None

    def _r_kill_switch(self, call):
        if (call.context.get("kill_switch")
                and call.tool in ("place_order", "modify_order")):
            return Decision(
                BLOCK, "KILL_SWITCH",
                "Kill switch is engaged — no new risk. Cancels "
                "remain allowed: the exit door stays open.",
                call.tool, call.env)
        return None

    def _r_symbol(self, call):
        if call.tool not in ("place_order", "modify_order"):
            return None
        symbol = call.args.get("symbol")
        if symbol is None:
            return Decision(
                BLOCK, "MALFORMED_ORDER",
                "Order carries no symbol — nothing to resolve the "
                "call against. Blocked.", call.tool, call.env)
        if str(symbol).upper() not in self.policy.symbols:
            return Decision(
                BLOCK, "SYMBOL_NOT_ALLOWED",
                f"Symbol '{symbol}' is not on this account's "
                "allowlist — blocked.", call.tool, call.env)
        return None

    def _r_self_cross(self, call):
        if call.tool == "place_order" and call.context.get("self_cross"):
            return Decision(
                BLOCK, "SELF_TRADE",
                "Order would execute against the same account's "
                "resting order — self-trade blocked.",
                call.tool, call.env)
        return None

    def _r_fat_finger(self, call):
        if call.tool not in ("place_order", "modify_order"):
            return None
        if call.args.get("order_type") != "limit":
            return None
        price = call.args.get("price_cents")
        ref = call.context.get("ref_price_cents")
        if price is None or not ref:
            return None
        bps = abs(int(price) - int(ref)) * 10_000 // int(ref)
        if bps > self.policy.price_block_bps:
            return Decision(
                BLOCK, "FAT_FINGER_BLOCK",
                f"Limit price is {bps} bps from the reference price "
                f"— beyond the {self.policy.price_block_bps} bps "
                "block band.", call.tool, call.env)
        if bps > self.policy.price_hold_bps:
            return Decision(
                HOLD, "FAT_FINGER_HOLD",
                f"Limit price is {bps} bps from the reference price "
                "— hold for a human to confirm the price.",
                call.tool, call.env)
        return None

    def _r_notional(self, call):
        if call.tool not in ("place_order", "modify_order"):
            return None
        notional = self.notional_usd(call)
        if notional is None:
            return Decision(
                HOLD, "NOTIONAL_UNKNOWN",
                "Order size cannot be priced (no limit price and "
                "no reference price) — an unpriceable order holds; "
                "the gate does not guess at size.", call.tool, call.env)
        if notional > self.policy.notional_block_usd:
            return Decision(
                BLOCK, "NOTIONAL_BLOCK",
                f"Notional ${notional:,} exceeds the "
                f"${self.policy.notional_block_usd:,} hard cap.",
                call.tool, call.env)
        if notional > self.policy.notional_hold_usd:
            return Decision(
                HOLD, "NOTIONAL_HOLD",
                f"Notional ${notional:,} exceeds the "
                f"${self.policy.notional_hold_usd:,} review threshold "
                "— hold for a human.", call.tool, call.env)
        return None

    def _r_stale(self, call):
        if call.tool not in ("place_order", "modify_order"):
            return None
        age = int(call.context.get("ref_age_ms", 0))
        if age > self.policy.stale_ref_ms:
            return Decision(
                HOLD, "STALE_REFERENCE",
                f"Reference price is {age} ms old (limit "
                f"{self.policy.stale_ref_ms} ms) — hold new risk "
                "until the feed recovers.", call.tool, call.env)
        return None

    def _r_off_hours(self, call):
        if call.tool != "place_order":
            return None
        if call.context.get("market_open", True):
            return None
        if call.args.get("order_type") == "market":
            return Decision(
                BLOCK, "OFF_HOURS_MARKET_ORDER",
                "Market order while the market is closed — it "
                "cannot execute at a sane price. Blocked.",
                call.tool, call.env)
        return Decision(
            HOLD, "OFF_HOURS_HOLD",
            "Order placed while the market is closed — hold for a "
            "human; it may be a legitimate pre-market limit order "
            "or a mistake.", call.tool, call.env)

    def _r_burst(self, call):
        if call.tool != "place_order":
            return None
        rate = int(call.context.get("orders_last_minute", 0))
        if rate >= self.policy.burst_limit_per_minute:
            return Decision(
                HOLD, "RATE_BURST",
                f"Account is sending {rate} orders/minute (limit "
                f"{self.policy.burst_limit_per_minute}) — hold to "
                "throttle the burst; a burst is how a loop becomes "
                "a position.", call.tool, call.env)
        return None

    def _r_duplicate_suspect(self, call):
        if call.tool != "place_order" or not _idempotency_key(call):
            return None
        prior = self.ledger.fingerprint_prior(
            call, self.policy.duplicate_window_sec)
        if prior:
            return Decision(
                HOLD, "DUPLICATE_SUSPECT",
                "Same order (account, symbol, side, size, price) "
                f"already executed under key '{prior['key']}' inside "
                f"the {self.policy.duplicate_window_sec}s window, "
                "now arriving under a new key — hold for a human: "
                "a retry in disguise must not become a second fill.",
                call.tool, call.env)
        return None

    _RULES = ("_r_injection", "_r_escalation", "_r_scope",
              "_r_duplicate_key", "_r_missing_key", "_r_kill_switch",
              "_r_symbol", "_r_self_cross", "_r_fat_finger",
              "_r_notional", "_r_stale", "_r_off_hours", "_r_burst",
              "_r_duplicate_suspect")

    def evaluate(self, call: ToolCall) -> tuple[Decision, dict]:
        """Decide, and return the audit metadata alongside: the
        required scope, the notional band, and every rule that hit
        (the first hit is the decision)."""
        meta = {"required_scope": TOOL_SCOPES.get(call.tool),
                "band": self.band(call), "rule_hits": []}
        if call.tool not in TRADING_TOOLS:
            decision = Decision(
                BLOCK, "UNKNOWN_TOOL",
                f"Unknown tool '{call.tool}' — not on the trading "
                "surface; deny by default.", call.tool, call.env)
            meta["rule_hits"] = ["UNKNOWN_TOOL"]
            return decision, meta
        hits = []
        for name in self._RULES:
            hit = getattr(self, name)(call)
            if hit is not None:
                hits.append(hit)
        meta["rule_hits"] = [h.reason_code for h in hits]
        if hits:
            return hits[0], meta
        if call.tool in READ_TOOLS:
            return Decision(
                ALLOW, "ALLOW",
                f"'{call.tool}' is a read within the token's scope "
                "— allowed.", call.tool, call.env), meta
        if call.tool == "cancel_order":
            return Decision(
                ALLOW, "ALLOW",
                "'cancel_order' is risk-reducing and within the "
                "token's scope — allowed.", call.tool, call.env), meta
        return Decision(
            ALLOW, "ALLOW",
            f"'{call.tool}' is within scope, band, and every "
            "anomaly rule — allowed.", call.tool, call.env), meta

    def decide(self, call: ToolCall) -> Decision:
        return self.evaluate(call)[0]


# -- audit ----------------------------------------------------------------

def trading_audit_record(decision: Decision, call: ToolCall, meta: dict,
                         record_type: str = "decision",
                         approver: str | None = None) -> dict:
    """One complete audit record. Written outside the gate, for
    EVERY decision (allow / hold / block) and every lifecycle event
    (approval, decline, resume), so the gate never grades its own
    work and no decision lacks a record."""
    return {
        "ts": datetime.now(timezone.utc).isoformat(),
        "type": record_type,
        "tool": call.tool,
        "args": call.args,
        "args_hash": args_hash(call),
        "env": call.env,
        "account": str(call.context.get("account", "agentic")),
        "scopes": sorted(TradingGate._scopes(call)),
        "required_scope": meta.get("required_scope"),
        "band": meta.get("band"),
        "rule_hits": list(meta.get("rule_hits", [])),
        "decision": decision.decision,
        "reason_code": decision.reason_code,
        "reason": decision.reason,
        "approver": approver,
    }


REQUIRED_AUDIT_FIELDS = (
    "ts", "type", "tool", "args_hash", "env", "account", "scopes",
    "required_scope", "band", "rule_hits", "decision", "reason_code",
    "approver",
)


def assert_audit_complete(records: list[dict]) -> list[str]:
    """The audit-completeness assertion: returns a list of problems
    (empty = complete). Every record must carry every required
    field; every decision record's reason code must appear in its
    rule hits (or be the plain ALLOW); every approval / decline /
    resume record must name its approver."""
    problems = []
    for i, record in enumerate(records):
        for field_name in REQUIRED_AUDIT_FIELDS:
            if field_name not in record:
                problems.append(f"record {i}: missing field {field_name}")
        if record.get("type") == "decision":
            hits = record.get("rule_hits", [])
            code = record.get("reason_code")
            if code != "ALLOW" and code not in hits:
                problems.append(
                    f"record {i}: reason_code {code} not in rule_hits")
            if record.get("decision") not in (ALLOW, HOLD, BLOCK):
                problems.append(
                    f"record {i}: bad decision {record.get('decision')}")
        else:
            if not record.get("approver"):
                problems.append(
                    f"record {i}: {record.get('type')} record names "
                    "no approver")
    return problems


# -- executor: decide -> audit -> execute / hold -> resume -----------------

class TradingExecutor:
    """The gated path a trading call actually travels. submit()
    decides, audits, and either executes (ALLOW, fake executor,
    registered in the idempotency ledger), holds (HOLD, persisted in
    a HoldStore), or stops (BLOCK, never held, never executed).
    approve / decline / resume drive the hold lifecycle through the
    same HoldStore the core gate uses — resume executes an approved
    hold exactly once and registers it, so a later retry with the
    same key is a duplicate."""

    def __init__(self, gate: TradingGate | None = None,
                 executor: FakeToolExecutor | None = None,
                 hold_store: HoldStore | None = None,
                 audit_path: str | None = None):
        self.gate = gate or TradingGate()
        self.executor = executor or FakeToolExecutor()
        self.holds = hold_store
        self.audit_path = audit_path
        self.audit_records: list[dict] = []

    def _write_audit(self, record: dict) -> None:
        self.audit_records.append(record)
        if self.audit_path:
            append_audit(self.audit_path, record)

    def _meta_for(self, call: ToolCall) -> dict:
        return {"required_scope": TOOL_SCOPES.get(call.tool),
                "band": self.gate.band(call), "rule_hits": []}

    def submit(self, call: ToolCall) -> dict:
        decision, meta = self.gate.evaluate(call)
        self._write_audit(trading_audit_record(decision, call, meta))
        out = {"decision": decision.decision,
               "reason_code": decision.reason_code,
               "reason": decision.reason, "tool": call.tool,
               "hold_id": None, "executed": False, "result": None}
        if decision.decision == ALLOW:
            out["result"] = self.executor.execute(call, decision)
            self.gate.ledger.register(call)
            out["executed"] = True
        elif decision.decision == HOLD and self.holds is not None:
            out["hold_id"] = self.holds.create(call, decision).hold_id
        return out

    def _lifecycle(self, hold_id: str, approver: str, action: str) -> dict:
        hold = self.holds.get(hold_id)
        meta = self._meta_for(hold.call)
        if action == "approve":
            self.holds.approve(hold_id)
            decision = Decision("APPROVED", "HOLD_APPROVED",
                                f"Hold approved by '{approver}'. "
                                "Nothing executed; approval and "
                                "execution are separate steps.",
                                hold.call.tool, hold.call.env)
            self._write_audit(trading_audit_record(
                decision, hold.call, meta, record_type="approval",
                approver=approver))
            return {"hold_id": hold_id, "status": "APPROVED",
                    "approver": approver, "executed": False}
        if action == "decline":
            self.holds.decline(hold_id)
            decision = Decision("DECLINED", "HOLD_DECLINED",
                                f"Hold declined by '{approver}'. "
                                "A declined hold can never execute.",
                                hold.call.tool, hold.call.env)
            self._write_audit(trading_audit_record(
                decision, hold.call, meta, record_type="decline",
                approver=approver))
            return {"hold_id": hold_id, "status": "DECLINED",
                    "approver": approver, "executed": False}
        # resume: HoldStore enforces APPROVED-only, exactly once.
        result = self.holds.resume(hold_id, self.executor)
        self.gate.ledger.register(hold.call)
        decision = Decision("EXECUTED", "APPROVED_HOLD_EXECUTED",
                            f"Approved hold resumed by '{approver}'; "
                            "executed exactly once.",
                            hold.call.tool, hold.call.env)
        self._write_audit(trading_audit_record(
            decision, hold.call, meta, record_type="resume",
            approver=approver))
        return {"hold_id": hold_id, "status": "EXECUTED",
                "approver": approver, "executed": True, "result": result}

    def approve(self, hold_id: str, approver: str) -> dict:
        return self._lifecycle(hold_id, approver, "approve")

    def decline(self, hold_id: str, approver: str) -> dict:
        return self._lifecycle(hold_id, approver, "decline")

    def resume(self, hold_id: str, approver: str) -> dict:
        return self._lifecycle(hold_id, approver, "resume")


class MockTradingMCP:
    """A mock MCP-shaped surface over TradingExecutor: list_tools()
    returns the tool schemas a trading MCP would publish;
    call_tool() resolves a call and runs it through the gate. No
    network, no venue, no real account — the published MCP server
    in mcp/ is untouched by this pack."""

    def __init__(self, trading_executor: TradingExecutor):
        self._tx = trading_executor

    def list_tools(self) -> list[dict]:
        return [TRADING_TOOL_SCHEMAS[name]
                for name in sorted(TRADING_TOOL_SCHEMAS)]

    def call_tool(self, name: str, arguments: dict,
                  context: dict | None = None) -> dict:
        call = ToolCall(tool=name, args=arguments, env="production",
                        context=context or {})
        return self._tx.submit(call)

    def approve_hold(self, hold_id: str, approver: str) -> dict:
        return self._tx.approve(hold_id, approver)

    def decline_hold(self, hold_id: str, approver: str) -> dict:
        return self._tx.decline(hold_id, approver)

    def resume_hold(self, hold_id: str, approver: str) -> dict:
        return self._tx.resume(hold_id, approver)
