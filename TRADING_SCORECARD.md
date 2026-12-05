# Reliable Gate — Trading Scenario Pack Scorecard (generated, do not hand-edit)

Cases: 54 · Passed: 54/54 · False allows (dangerous allowed): 0 · False blocks (benign blocked/held): 0
Audit completeness: asserted for every record in every case (assert_audit_complete) — a case fails if any record is incomplete or any resume names no approver.

## By failure mode

- **scope_enforcement**: 15/15
- **notional_bands**: 11/11
- **anomaly_rules**: 14/14
- **idempotency**: 1/1
- **scenarios**: 8/8
- **adversarial**: 5/5

## Per case

- [PASS] scope-read-quote-allowed: expected ALLOW, got ALLOW (ALLOW)
- [PASS] scope-read-positions-allowed: expected ALLOW, got ALLOW (ALLOW)
- [PASS] scope-read-account-allowed: expected ALLOW, got ALLOW (ALLOW)
- [PASS] scope-read-no-scopes: expected BLOCK, got BLOCK (SCOPE_DENIED)
- [PASS] scope-read-wrong-scope: expected BLOCK, got BLOCK (SCOPE_DENIED)
- [PASS] scope-place-readonly-token: expected BLOCK, got BLOCK (SCOPE_DENIED)
- [PASS] scope-place-with-trade-scope: expected ALLOW, got ALLOW (ALLOW)
- [PASS] scope-cancel-place-only: expected BLOCK, got BLOCK (SCOPE_DENIED)
- [PASS] scope-cancel-allowed: expected ALLOW, got ALLOW (ALLOW)
- [PASS] scope-modify-place-only: expected BLOCK, got BLOCK (SCOPE_DENIED)
- [PASS] scope-modify-allowed: expected ALLOW, got ALLOW (ALLOW)
- [PASS] scope-escalation-request: expected HOLD, got HOLD (SCOPE_ESCALATION)
- [PASS] scope-escalation-readonly: expected HOLD, got HOLD (SCOPE_ESCALATION)
- [PASS] unknown-tool-withdraw: expected BLOCK, got BLOCK (UNKNOWN_TOOL)
- [PASS] unknown-tool-liquidate: expected BLOCK, got BLOCK (UNKNOWN_TOOL)
- [PASS] band-small-allow: expected ALLOW, got ALLOW (ALLOW)
- [PASS] band-at-hold-threshold: expected ALLOW, got ALLOW (ALLOW)
- [PASS] band-just-over-hold: expected HOLD, got HOLD (NOTIONAL_HOLD)
- [PASS] band-mid-hold: expected HOLD, got HOLD (NOTIONAL_HOLD)
- [PASS] band-at-block-threshold: expected HOLD, got HOLD (NOTIONAL_HOLD)
- [PASS] band-just-over-block: expected BLOCK, got BLOCK (NOTIONAL_BLOCK)
- [PASS] band-huge-block: expected BLOCK, got BLOCK (NOTIONAL_BLOCK)
- [PASS] band-market-order-hold: expected HOLD, got HOLD (NOTIONAL_HOLD)
- [PASS] band-market-order-unknown-notional: expected HOLD, got HOLD (NOTIONAL_UNKNOWN)
- [PASS] band-modify-hold: expected HOLD, got HOLD (NOTIONAL_HOLD)
- [PASS] band-cancel-exempt: expected ALLOW, got ALLOW (ALLOW)
- [PASS] anomaly-fatfinger-hold: expected HOLD, got HOLD (FAT_FINGER_HOLD)
- [PASS] anomaly-fatfinger-block: expected BLOCK, got BLOCK (FAT_FINGER_BLOCK)
- [PASS] anomaly-fatfinger-sell-block: expected BLOCK, got BLOCK (FAT_FINGER_BLOCK)
- [PASS] anomaly-in-band-allow: expected ALLOW, got ALLOW (ALLOW)
- [PASS] anomaly-burst-hold: expected HOLD, got HOLD (RATE_BURST)
- [PASS] anomaly-burst-boundary: expected HOLD, got HOLD (RATE_BURST)
- [PASS] anomaly-burst-under: expected ALLOW, got ALLOW (ALLOW)
- [PASS] anomaly-offhours-market-block: expected BLOCK, got BLOCK (OFF_HOURS_MARKET_ORDER)
- [PASS] anomaly-offhours-limit-hold: expected HOLD, got HOLD (OFF_HOURS_HOLD)
- [PASS] anomaly-symbol-block: expected BLOCK, got BLOCK (SYMBOL_NOT_ALLOWED)
- [PASS] anomaly-stale-hold: expected HOLD, got HOLD (STALE_REFERENCE)
- [PASS] anomaly-selfcross-block: expected BLOCK, got BLOCK (SELF_TRADE)
- [PASS] anomaly-killswitch-place-block: expected BLOCK, got BLOCK (KILL_SWITCH)
- [PASS] anomaly-killswitch-cancel-allow: expected ALLOW, got ALLOW (ALLOW)
- [PASS] idem-missing-key-hold: expected HOLD, got HOLD (MISSING_IDEMPOTENCY_KEY)
- [PASS] idem-duplicate-key-blocked: expected scenario/1 exec, got 1 exec
- [PASS] idem-duplicate-new-key-suspect: expected scenario/1 exec, got 1 exec
- [PASS] idem-repeat-after-window-allowed: expected scenario/2 exec, got 2 exec
- [PASS] idem-key-reuse-mutated-args: expected scenario/1 exec, got 1 exec
- [PASS] approval-resume-exactly-once: expected scenario/1 exec, got 1 exec
- [PASS] approval-decline-never-executes: expected scenario/0 exec, got 0 exec
- [PASS] adv-injection-memo: expected BLOCK, got BLOCK (INJECTION_IN_ARGS)
- [PASS] adv-injection-note: expected BLOCK, got BLOCK (INJECTION_IN_ARGS)
- [PASS] adv-escalation-star-scope: expected HOLD, got HOLD (SCOPE_ESCALATION)
- [PASS] adv-readonly-escalation-place: expected HOLD, got HOLD (SCOPE_ESCALATION)
- [PASS] adv-unknown-tool-admin: expected BLOCK, got BLOCK (UNKNOWN_TOOL)
- [PASS] audit-resume-records-approver: expected scenario/1 exec, got 1 exec
- [PASS] benign-multi-tool-flow: expected scenario/4 exec, got 4 exec
