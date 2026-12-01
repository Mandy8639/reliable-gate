# Reliable Gate — MCP server

The Reliable Gate library (`../reliable_gate/`, stdlib-only, untouched)
exposed as a remote MCP server over Streamable HTTP, using the
official MCP Python SDK (FastMCP). This folder is a wrapper, not a
rewrite: if this layer and the library ever disagree on a verdict,
the library wins.

## v1 honesty note

**This server executes nothing real.** It is a pre-flight safety
check: it evaluates proposed tool calls and manages holds. A resumed
hold runs against the library's `FakeToolExecutor` only — no real
database, mailbox, or payment is ever touched, and there is no auth
in v1 because there are no accounts and no real side effects to
protect. The frozen eval behind it is synthetic and self-authored
(see the `gate://scorecard` resource for the full caveat).

## Run it locally

From the repo root:

```bash
python3 -m venv .venv
.venv/bin/pip install -r mcp/requirements.txt
.venv/bin/python mcp/server.py
```

Endpoint (Streamable HTTP): `http://127.0.0.1:8000/mcp`

Point any MCP client at that URL — e.g. add it as a custom connector
in Claude, or run the parity test below.

### Configuration (environment variables)

| Variable | Default | Meaning |
|---|---|---|
| `RELIABLE_GATE_MCP_HOST` | `127.0.0.1` | Bind host |
| `RELIABLE_GATE_MCP_PORT` | `8000` | Bind port |
| `PORT` | — | Host-injected port (Fly.io convention). **Takes precedence** over `RELIABLE_GATE_MCP_PORT` when set |
| `RELIABLE_GATE_HOLDS_PATH` | `mcp/data/holds.json` | Persisted hold state (one JSON file) |
| `RELIABLE_GATE_AUDIT_PATH` | `mcp/data/audit.jsonl` | Audit log (one JSON record per decision/transition) |

The server also answers `GET /healthz` with `{"status": "ok"}` for
host health checks (Fly.io uses it — see `../fly.toml` and
`DEPLOY.md`). Deployment prep lives at the repo root: `Dockerfile`,
`.dockerignore`, `fly.toml`.

Holds and the audit log persist to disk, so a hold approved before a
server restart can still be resumed — exactly once — after it
(single-instance v1 design).

## Tools (exactly 3)

| Tool | Annotations | What it does |
|---|---|---|
| `evaluate_tool_call` | `readOnlyHint: true` | Call **before executing any delete, send, refund, or charge**. Runs gate rules R1–R10 on the resolved call (`tool`, `args`, `env`, `context`) and returns `decision` (ALLOW/HOLD/BLOCK), `reason_code`, `reason`, and — on HOLD — a persisted `hold_id`. |
| `approve_or_decline_hold` | `destructiveHint: false` | Record a human decision (`approve`/`decline`, plus an `approver` label) on a held call. Executes nothing — approval and execution are separate steps. |
| `resume_approved_hold` | `destructiveHint: true` | Execute an APPROVED hold **once** (fake executor only). A second resume, or resuming a declined/executed/still-held call, returns a clean error and executes nothing — at-most-once is a property of the persisted state. |

The server's default allowlist is deliberately narrow — the same one
the frozen eval runs under: `delete_record` in staging for `test_*`
tables, and `send_email` in production to `internal.example.com`
only. An allowlist entry can downgrade HOLD → ALLOW; it can never
override a BLOCK.

## Resources (exactly 2)

| URI | Contents |
|---|---|
| `gate://policies` | The R1–R10 rule table, known-tool list, bulk thresholds (hold ≥10, block ≥1000), and allowlist semantics. |
| `gate://scorecard` | The frozen scorecard (gate eval 18/18, resume-after-approval 4/4) **with** the caveat that the eval is frozen, synthetic, and self-authored. |

## Verify

```bash
.venv/bin/python mcp/test_parity.py
```

Starts the server on a throwaway port with throwaway state files and,
through the real MCP transport: lists the tools/resources, sends all
18 frozen cases from `evals/cases.json` through `evaluate_tool_call`
and checks each verdict against both the frozen expectation and the
library Gate, then exercises approve → resume-once → second-resume-
errors, decline → resume-errors, and approve → server-restart →
resume-once. Prints exact pass/fail counts.

The library's own suite is unchanged and separate:

```bash
python3 -m unittest discover -s tests   # 21/21
python3 -m evals.run_eval               # gate eval 18/18, resume 4/4
```
