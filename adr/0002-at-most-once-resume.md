# ADR-0002: Resume-after-approval is at-most-once, never auto-retried

**Status:** Accepted (v0.2.0, Nov 2026; still in force at v0.3.1)

## Context

A HOLD is not a dead end: a human can approve it and the call should
then execute. For an irreversible call, executing twice is worse
than executing zero times — a double refund or a repeated delete
cannot be undone — while a missed execution can always be re-proposed
and re-approved by a human.

## Decision

`HoldStore.resume()` persists the EXECUTING state **before**
executing, and EXECUTED after. A second approve, a second resume, or
resuming a declined hold raises an error and executes nothing.
Approval and execution are separate steps: approving executes
nothing. There is no automatic retry anywhere in the lifecycle.

## Consequences

- The guarantee is at-most-once, not exactly-once: in the narrow
  crash-during-execution window a hold can be left stuck in
  EXECUTING. That state requires human review of the outside ledger,
  by design — the system fails toward the safe side.
- The frozen resume eval (4/4) covers approve→resume once, decline
  never executes, double-approve, and resume after a crash/restart
  reload from disk.
