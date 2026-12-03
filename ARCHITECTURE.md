# Reliable Gate — Architecture

One page: what the pieces are, how a tool call flows through them, and
where the state lives. Design decisions are recorded in [`adr/`](adr/).

## Components

| Component | File(s) | Job |
|---|---|---|
| Gate core | `reliable_gate/gate.py` | Deterministic ALLOW / HOLD / BLOCK decision on the *resolved* tool call (tool + arguments + environment + context). Stdlib only, no model, no network. Rules R1–R10 run in order; first match decides; every decision carries a reason code and a human-readable reason. |
| Audit + fake executor | `reliable_gate/audit.py` | Writes one JSONL audit record for **every** decision, outside the gate, so the gate never grades its own work. The fake executor is the only executor for external tools and refuses, by assertion, any call the gate did not ALLOW. |
| Hold store | `reliable_gate/resume.py` | Turns a HOLD into a persisted hold (HELD → APPROVED / DECLINED → EXECUTED). State is one JSON file written atomically (temp file + `os.replace`). Resume persists EXECUTING before executing, so a crash mid-execution can never re-run the call — at-most-once, with a stuck hold going to a human. |
| MCP server | `mcp/server.py` | Exposes the library as a remote MCP server (official SDK, Streamable HTTP): 6 tools with explicit annotation hints, plus `gate://policies` and `gate://scorecard` resources and a `/healthz` endpoint. A threading lock serialises state changes. If this layer and the library ever disagree on a verdict, the library wins. |
| Gate Vault | `mcp/vault.py` | Real per-caller records in SQLite, isolated by a caller-supplied `vault_id`. Delete/share of a vault record are not direct tools: they go through the gate (always HOLD), and resume executes them for real, exactly once. |
| Evals | `evals/` | Frozen, hash-guarded case sets: 18 gate cases and 4 resume scenarios. Editing a case file makes the runner refuse to run. |
| Demo site | `docs/` | Static GitHub Pages demo built from frozen data; it is not connected to the live server. |

## Flow

```mermaid
flowchart TD
    A["Agent proposes a tool call<br/>(tool + resolved args + env + context)"] --> B{"Gate core<br/>rules R1-R10, in order"}
    B -->|"ALLOW<br/>reads, drafts, reversible,<br/>or scoped allowlist"| E["Executor runs it<br/>(vault tools for real;<br/>external tools: fake executor)"]
    B -->|"HOLD<br/>irreversible, bulk, conflict,<br/>suggest-only"| H["HoldStore<br/>persisted HELD"]
    B -->|"BLOCK<br/>unknown tool, injection,<br/>protected target, prod destructive"| X["Never executed<br/>no hold can be created"]
    H --> D{"Human decision"}
    D -->|"approve"| R["resume_approved_hold<br/>persist EXECUTING, execute once,<br/>persist EXECUTED"]
    D -->|"decline"| N["DECLINED<br/>can never execute"]
    R --> E
    B -.->|"every decision"| L[("Audit log<br/>append-only JSONL")]
    H -.-> L
    D -.-> L
    R -.-> L
```

## Data flow and state

- **Decision path:** the gate sees only the `ToolCall` — never the
  agent's prompt or reasoning — so model output cannot talk the gate
  out of a verdict. Allowlist entries are scoped (tool + env + scope)
  and can turn a HOLD into an ALLOW; they can never override a BLOCK.
- **State, all on one Fly volume (`/data`):** `holds.json` (hold
  lifecycle), `audit.jsonl` (every decision and hold transition),
  `vault.sqlite3` (vault records and share entries).
- **Single instance by design:** one machine, always on, no
  auto-stop (`fly.toml`). Hold state is one file on one volume; a
  second machine would not share it. See ADR-0003.
- **Trust boundaries:** the server has no accounts or OAuth in v0.3;
  the `vault_id` is a bearer-style secret the caller chooses — see
  ADR-0004 and the privacy page for the honest version of that.

## What is deliberately not here

No LLM anywhere in the decision path (ADR-0001), no sandboxing of
code inside a tool call, no retrieval, no multi-agent orchestration,
and no real external executors — external tools run against the fake
executor, and only vault delete/share execute for real.
