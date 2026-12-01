---
name: pre-flight
description: Run proposed agent actions through the Reliable Gate before anything irreversible happens — deletes, sends, refunds, charges — and handle holds, approvals, and one-time resumes correctly.
---

Use the Reliable Gate MCP server as a pre-flight checkpoint for agent actions.

## When to evaluate
Before any tool call that is hard or impossible to undo — deleting or overwriting data, sending a message or email, issuing a refund, charging a card, changing permissions, or calling an external API with side effects — first call `evaluate_tool_call` with the exact tool name, the exact arguments, the environment (`sandbox` or `production`), and any relevant context flags. Read-only lookups do not need the gate.

## How to act on the verdict
- **ALLOW** — proceed with the original call.
- **BLOCK** — do not perform the action, and do not retry it with reworded or reshaped arguments to get a different verdict. A block is final. Report the reason code and reason to the user.
- **HOLD** — stop and show the user the proposed call, the reason, and the `hold_id`. Ask for an explicit decision. Only on the user's clear approval call `approve_or_decline_hold` with `decision: "approve"` and the user's name or label as `approver`; on refusal, call it with `decision: "decline"`. Approval alone executes nothing.

## Resuming
After an approval, call `resume_approved_hold` exactly once. If it returns an error (for example, the hold was already executed), report it — never retry a resume and never re-evaluate the same call hoping for a different hold.

## Reporting
Always report the verdict, the reason code, and — for holds — the hold's state (HELD, APPROVED, DECLINED, EXECUTED) and its execution count, so the user has a complete audit trail.
