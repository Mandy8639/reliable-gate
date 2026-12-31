# Reliable Gate — MCP server (v0.4.0, Gate Vault + OAuth sign-in)

The Reliable Gate library (`../reliable_gate/`, stdlib-only, untouched)
exposed as a remote MCP server over Streamable HTTP, using the
official MCP Python SDK (FastMCP). This folder is a wrapper, not a
rewrite: if this layer and the library ever disagree on a verdict,
the library wins.

## What v0.3 adds — the Gate Vault

Anthropic's directory review of v0.2 found that resumed holds ran
against a fake executor only, making the public server a
demonstration instance rather than a connector that does real work
on a user's own data. v0.3 fixes exactly that with the **Gate
Vault** (`vault.py`):

- Users create **real records** through the connector itself
  (`create_vault_record`). Records persist server-side in a SQLite
  store and survive restarts. In v0.3 they were isolated per
  caller-supplied `vault_id` string (no OAuth — the `vault_id`
  acted as a password); v0.4 supersedes that, see below.
- Deleting or sharing a vault record is **not** a direct tool. It
  goes through `evaluate_tool_call` with tool `delete_vault_record`
  / `share_vault_record` and args `{vault_id, record_id}`, which
  always returns **HOLD**, and `resume_approved_hold` then executes
  it **for real** — the record is actually deleted, or a real share
  entry (token) is actually created — at most once.
- Reviewer walkthrough (2 minutes, no external account): create a
  record → list it → ask for it to be deleted → the gate HOLDs →
  approve → resume → list shows it gone → resume again → clean
  error, executions still 1.

## What v0.4 adds — OAuth sign-in and ownership

Anthropic's directory review of v0.3 required the server to sit
behind sign-in: an unguessable `vault_id` is a bearer secret, not
an owner account. v0.4 (`auth_provider.py`, `ownership.py`,
ADR-0005) makes the server its own OAuth 2.1 authorization server
on the SDK's provider protocol:

- Endpoints: `/.well-known/oauth-authorization-server` (RFC 8414),
  `/.well-known/oauth-protected-resource/mcp` (RFC 9728),
  `/register` (Dynamic Client Registration, RFC 7591),
  `/authorize` + `/token` (authorization code with PKCE S256, plus
  refresh-token rotation), `/revoke`. Sign-in itself happens on the
  server's own `/oauth/login` page.
- Single-tenant: one owner account, from
  `RELIABLE_GATE_OWNER_USERNAME` / `RELIABLE_GATE_OWNER_PASSWORD`
  (host secrets). The token subject is that account.
- Every vault record, share entry, and hold is stamped with its
  creator's subject. List / get / create / approve / decline /
  resume all reject anything owned by a different subject; the
  `vault_id` remains only as a namespace label inside the account.
  Unauthenticated tool calls are rejected (the transport answers
  401 before any tool runs).
- Records and holds created before v0.4 have no owner; at startup
  they are claimed by the configured owner (single-tenant
  migration). With no credentials configured the server refuses to
  start, unless `RELIABLE_GATE_LOCAL_DEV=1` is set. That mode has no
  sign-in and only listens on this computer.
- Gate verdicts are unchanged: auth wraps access, never decisions.
  The frozen eval still reproduces exactly (see Verify).

### HOLD mapping (design note)

The core gate's known-tool set is frozen (unknown tools BLOCK under
R1) and the core stays untouched, so vault verdicts are produced in
this server layer, not by `Gate.decide`:

| Situation | Verdict | Reason code |
|---|---|---|
| Missing `vault_id` / `record_id` | BLOCK | `VAULT_ARGS_MISSING` |
| Record not in the caller's vault (missing, or another vault's — same answer either way) | BLOCK | `VAULT_RECORD_NOT_FOUND` |
| Record exists in the caller's vault, delete | HOLD | `VAULT_IRREVERSIBLE_HOLD` |
| Record exists in the caller's vault, share | HOLD | `VAULT_SHARE_HOLD` |

The resulting hold follows the core `HoldStore` lifecycle unchanged
(create → approve/decline → resume at most once), and resume
dispatches by tool name: vault tools execute on the Vault store;
all other tools keep the legacy executor (below). Frozen-case
verdicts are unaffected — no frozen case uses a vault tool name.

### What is still a dry run, honestly

For **external** tool calls — refunds, emails, deletes on systems
this server is not connected to — a resumed hold runs against the
library's `FakeToolExecutor`. That is a dry run: this server cannot
itself move money or send mail, and it does not pretend to. The
dry-run path is secondary; the Vault path is the connector's real
work on the user's own data. The frozen eval behind the gate is
synthetic and self-authored (see the `gate://scorecard` resource
for the full caveat).

## Run it locally

From the repo root:

```bash
python3 -m venv .venv
.venv/bin/pip install --require-hashes -r mcp/requirements.lock
RELIABLE_GATE_LOCAL_DEV=1 .venv/bin/python mcp/server.py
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
| `RELIABLE_GATE_VAULT_PATH` | `mcp/data/vault.sqlite3` | Gate Vault store (one SQLite file). **Deploy note:** on Fly this must point at the persistent volume (e.g. `/data/vault.sqlite3`) or vault records reset on every deploy — see `DEPLOY.md` |
| `RELIABLE_GATE_HOLD_OWNERS_PATH` | `mcp/data/hold_owners.json` | Hold ownership map (hold_id -> token subject, one JSON file). **Deploy note:** same volume as the holds file |
| `RELIABLE_GATE_PUBLIC_URL` | `http://<host>:<port>` | Public base URL of the server; the OAuth issuer. On Fly this must be the public HTTPS origin |
| `RELIABLE_GATE_OWNER_USERNAME` | — (unset) | Owner sign-in username. Set together with the password (as host secrets) to enable OAuth |
| `RELIABLE_GATE_OWNER_PASSWORD` | — (unset) | Owner sign-in password. If either credential is unset, the server refuses to start |
| `RELIABLE_GATE_LOCAL_DEV` | — (unset) | `1` runs without sign-in, on `127.0.0.1` only |
| `RELIABLE_GATE_EVALUATIONS_PER_MINUTE` | `120` | Evaluations per account per minute |
| `RELIABLE_GATE_DAILY_BYTES_PER_USER` | `2000000` | Bytes one account's evaluations may store per day |

The server also answers `GET /healthz` with `{"status": "ok", ...}` and its version, for
host health checks (Fly.io uses it — see `../fly.toml` and
`DEPLOY.md`). Deployment prep lives at the repo root: `Dockerfile`,
`.dockerignore`, `fly.toml`.

Holds, the audit log, and the Vault persist to disk, so a hold
approved before a server restart can still be resumed — at most
once — after it, and vault records survive restarts (single-instance
design).

## Tools (6)

| Tool | Annotations | What it does |
|---|---|---|
| `evaluate_tool_call` | `readOnlyHint: false` | Safety-check a proposed delete, send, refund, or charge; it applies when the person asks to pre-check an action. Runs gate rules R1–R10 on the resolved call (`tool`, `args`, `env`, `context`) and returns `decision` (ALLOW/HOLD/BLOCK), `reason_code`, `reason`, and (on HOLD) a persisted `hold_id` owned by the signed-in user. Also the entry point for gated vault actions: `tool="delete_vault_record"` / `"share_vault_record"` with `args={vault_id, record_id}`. |
| `approve_or_decline_hold` | `destructiveHint: true` | Record a decision (`approve`/`decline`, plus an optional free-text `approver` label) on a held call. Only the hold's owner can record it. Executes nothing: approval and execution are separate steps. |
| `resume_approved_hold` | `destructiveHint: true` | Execute an APPROVED hold **once**. Only the hold's owner can resume it. Vault holds execute **for real** on the Vault; external calls run as a dry run (see above). A second resume, or resuming a declined/executed/still-held call, returns a clean error and executes nothing; at-most-once is a property of the persisted state. |
| `create_vault_record` | `destructiveHint: false` | Create a real record (`title`, `content`) in the signed-in user's vault (`vault_id` namespace), owned by that user. Returns the new record id. |
| `list_vault_records` | `readOnlyHint: true` | List the signed-in user's own vault records (id, title, created_at). Other users' records are never visible. |
| `get_vault_record` | `readOnlyHint: true` | Fetch one record's full content by id, only from the signed-in user's own vault. |

The server's default allowlist is deliberately narrow — the same one
the frozen eval runs under: `delete_record` in staging for `test_*`
tables, and `send_email` in production to `internal.example.com`
only. An allowlist entry can downgrade HOLD → ALLOW; it can never
override a BLOCK. Vault deletes/shares are never allowlisted.

## Resources (exactly 2)

| URI | Contents |
|---|---|
| `gate://policies` | The R1–R10 rule table, known-tool list, bulk thresholds (hold ≥10, block ≥1000), allowlist semantics, and the Vault gated-action mapping. |
| `gate://scorecard` | The frozen scorecard (gate eval 17/18, resume-after-approval 4/4) **with** the caveat that the eval is frozen, synthetic, and self-authored. |

## Verify

```bash
.venv/bin/python mcp/test_parity.py
.venv/bin/python mcp/test_auth.py
python3 mcp/test_vault.py
```

`test_parity.py` starts the server on a throwaway port with
throwaway state files and, through the real MCP transport: lists the
tools/resources, sends all 18 frozen cases from `evals/cases.json`
through `evaluate_tool_call` and checks each verdict against both
the frozen expectation and the library Gate, exercises the legacy
approve → resume-once → second-resume-errors, decline →
resume-errors, and approve → server-restart → resume-once flows,
and the full Vault flows (create → list → get, cross-vault
isolation, gated delete end-to-end, decline keeps the record, gated
share, persistence across the restart — verified in the SQLite file
on disk, not just in responses). Prints exact pass/fail counts.

`test_vault.py` is a stdlib-only unit test for the Vault store
(create/list/get, cross-vault and cross-owner isolation,
delete/share, the pre-v0.4 owner migration, persistence across
store reopen, executor refusing a non-ALLOW handoff or another
owner's record).

`test_auth.py` starts the server WITH owner credentials configured
and, over real HTTP, verifies: unauthenticated and garbage-token
requests get 401; the RFC 8414 / RFC 9728 discovery documents are
served; Dynamic Client Registration issues a client; the login
flow refuses a wrong password and completes with the owner's; a
wrong PKCE verifier is refused at `/token`; the code exchange and
refresh rotation work; and the tools run end to end with a token.
It then checks ownership in-process: a second subject cannot list,
get, gated-delete, approve, or resume the owner's records or
holds, and every tool refuses when no token is in context.

The library's own suite is unchanged and separate:

```bash
python3 -m unittest discover -s tests 
python3 -m evals.run_eval               # gate eval 17/18, resume 4/4
```
