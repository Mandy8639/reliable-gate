# Reliable Gate MCP — Fly.io deploy runbook (Phase 2)

Everything in this repo is prepped and locally verified. This runbook
is the remaining path to `https://mcp.manideepgouraram.com/mcp`.

> **v0.5 note (multi-user accounts, read before deploying v0.5):**
> v0.5 adds self-serve sign-up, a permanent reviewer account, and
> persistent OAuth clients and tokens (ADR-0006).
>
> 1. 👤 **Reviewer secrets (Mani only):**
>    ```bash
>    fly secrets set RELIABLE_GATE_REVIEWER_USERNAME=<reviewer username> \
>                    RELIABLE_GATE_REVIEWER_PASSWORD=<reviewer password>
>    ```
>    The account and its three sample records in `review-demo` are
>    created on the next start. Keep it permanently; directory
>    reviewers re-test later. Give these credentials only to
>    reviewers, in each directory's private review-details field.
> 2. 🤖 `fly.toml` already sets `RELIABLE_GATE_ACCOUNTS_PATH =
>    /data/accounts.sqlite3` on the existing volume.
> 3. ⚠️ **The first v0.5 deploy still signs everyone out once**: v0.4
>    held clients and tokens in memory, so they cannot carry over.
>    From v0.5 on, restarts and deploys keep connections.
> 4. Rehearse on a throwaway Fly app first (`fly.staging.toml`), and
>    never deploy to production while a directory review is active
>    without telling the reviewer first.
> 5. Publish the privacy and terms pages (docs/) on the same day as
>    the production deploy, replacing `[publish date]`.
> 6. Full production sequence (Anthropic email, deploy, OpenAI
>    submission): `RELEASE-v0.5-CHECKLIST.md` at the repo root.

> **v0.4 note (OAuth sign-in — read before deploying v0.4):**
> Anthropic's directory review requires sign-in, and v0.4 adds it.
> Three things must be in place at deploy time, or the server starts
> in local-dev mode with sign-in DISABLED (the startup banner says
> so in plain words; check `fly logs` after any deploy):
>
> 1. 👤 **Secrets (Mani only, never in the repo or fly.toml):**
>    ```bash
>    fly secrets set RELIABLE_GATE_OWNER_USERNAME=<owner username> \
>                    RELIABLE_GATE_OWNER_PASSWORD=<owner password>
>    ```
>    Mani chooses the password himself; it is never written down in
>    this repo.
> 2. 🤖 **Public URL:** `fly.toml` `[env]` already sets
>    `RELIABLE_GATE_PUBLIC_URL = "https://mcp.manideepgouraram.com"`
>    (the OAuth issuer) and `RELIABLE_GATE_HOLD_OWNERS_PATH =
>    /data/hold_owners.json` (the hold-ownership map, on the same
>    volume as `holds.json`). No new volume is needed.
> 3. 🤖 **One-time migration:** the first v0.4 start claims all
>    pre-v0.4 vault records, shares, and holds (which carry no
>    owner) for the configured owner account. Nothing is reassigned
>    after that. After deploying, verify from a Claude conversation:
>    connect (expect the OAuth sign-in flow), list a vault created
>    before v0.4, and confirm the records are still there.
>
> Clients (Claude included) register themselves via Dynamic Client
> Registration and re-sign-in after a server restart; tokens and
> client registrations are in-memory by design (ADR-0005).

> **v0.3 note (Gate Vault):** the Vault SQLite file MUST live on the
> existing persistent volume or vault records reset on every deploy.
> This is already wired: `fly.toml` `[env]` and the `Dockerfile` both
> set `RELIABLE_GATE_VAULT_PATH = /data/vault.sqlite3`, and `/data` is
> the `reliable_gate_data` volume mount (the same volume that already
> holds `holds.json` / `audit.jsonl`). **No new volume is needed.**
> After deploying v0.3, verify persistence explicitly: create a vault
> record on the live server, redeploy (or restart the machine), and
> confirm the record is still listed.

**Who does what**

- 👤 **Mani only** — anything involving his Fly.io account, payment
  method, or domain registrar. Muse cannot and must not do these.
- 🤖 **Muse** — repo-side commands, deploys from the prepared config,
  and post-deploy verification, once Mani is logged in.

**Prepared already (do not redo)**

- `Dockerfile` (repo root) — Python 3.12 slim, binds `0.0.0.0:8080`
- `.dockerignore` (repo root)
- `fly.toml` — app `reliable-gate-mcp`, region `iad`, volume mount
  `reliable_gate_data` → `/data`, `min_machines_running = 1`,
  `auto_stop_machines = false`, HTTP check on `/healthz`
- `mcp/server.py` — honours Fly's `PORT` env var (takes precedence
  over `RELIABLE_GATE_MCP_PORT`) and serves `GET /healthz`
- `docs/` — GitHub Pages demo page + `demo-snapshot.json` (real
  responses captured from a local Fly-style run)

---

## Step 1 👤 — Install flyctl and create/log into Mani's Fly.io account

```bash
# macOS (his Mac):
brew install flyctl
# or: curl -L https://fly.io/install.sh | sh

fly auth signup   # first time — use Mani's own email
fly auth login    # if the account already exists
```

Fly may ask for a **payment method** before it will run machines or
volumes, even at this size. Expected running cost for one
shared-cpu-1x / 256 MB machine kept always-on plus a 1 GB volume:
roughly **$3–6/month** (inside the plan's ~$5–10/mo budget). Adding
the card is 👤 Mani's step.

## Step 2 🤖 — Create the app and the volume

From the repo root (`~/workspace/reliable-gate-minimal`):

```bash
fly apps create reliable-gate-mcp
```

> ⚠️ App names are globally unique — availability is only confirmed
> here. If `reliable-gate-mcp` is taken, create with a free variant
> (e.g. `reliable-gate-mcp-mani`) and update `app =` in `fly.toml`
> **and** every `<app>.fly.dev` reference below to match.

```bash
fly volumes create reliable_gate_data --size 1 --region iad
```

The volume must exist **before** the first deploy (fly.toml mounts
it), and it must be in the app's primary region (`iad`).

Do **not** run `fly launch` — the config is already written; launching
would regenerate it.

## Step 3 🤖 — Deploy

```bash
fly deploy
fly status          # expect 1 machine, started, in iad
```

## Step 4 🤖 — Verify on the Fly subdomain (before DNS)

```bash
curl -s https://reliable-gate-mcp.fly.dev/healthz
# expect: {"status":"ok","service":"reliable-gate-mcp"}
```

Then a real MCP handshake against the deployed server:

```bash
curl -s -X POST https://reliable-gate-mcp.fly.dev/mcp \
  -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"deploy-check","version":"0.1"}}}'
# expect a JSON-RPC result naming the "Reliable Gate" server
```

Full functional check: point the MCP Inspector at the live URL and
run one BLOCK and one HOLD → approve → resume flow:

```bash
npx @modelcontextprotocol/inspector
# connect to https://reliable-gate-mcp.fly.dev/mcp (Streamable HTTP)
```

(`mcp/test_parity.py` is local-only — it starts its own server — so
it is not the live check; the Inspector/Claude-connector pass is.)

## Step 5 🤖 + 👤 — Custom domain `mcp.manideepgouraram.com`

🤖 Ask Fly for the certificate:

```bash
fly certs add mcp.manideepgouraram.com
fly certs show mcp.manideepgouraram.com
```

👤 **Mani adds the DNS records** at wherever `manideepgouraram.com`'s
DNS is managed. Fly's `certs show` output is authoritative — copy the
values it prints verbatim. For a subdomain they are typically:

| Type | Name / host | Value |
|---|---|---|
| CNAME | `mcp` | `reliable-gate-mcp.fly.dev` |
| CNAME | `_fly-verify.mcp` | the exact verification value `fly certs show` prints (per-domain, cannot be pre-written here) |

If Fly instead prints A/AAAA records for the app, use those exactly
as shown. DNS propagation can take a few minutes to a few hours.

🤖 Then re-check until the cert is issued:

```bash
fly certs show mcp.manideepgouraram.com   # expect the cert ready/issued
curl -s https://mcp.manideepgouraram.com/healthz
```

## Step 6 🤖 — Verify on the real domain (Phase 2 "done" gate)

```bash
curl -s https://mcp.manideepgouraram.com/healthz
# MCP initialize handshake, same JSON-RPC body as Step 4,
# against https://mcp.manideepgouraram.com/mcp
```

Then the plan's actual done-criterion: **add the server as a custom
connector in Claude** (Mani's paid account) at
`https://mcp.manideepgouraram.com/mcp` and call each of the 3 tools
from a conversation — BLOCK case, HOLD → approve → resume-once, and a
second resume that must refuse.

## Step 7 👤/🤖 — Turn on the demo page (GitHub Pages)

The demo under `docs/` goes live only when the repo is pushed and
Pages is enabled — that push is Mani's review step, separate from
this deploy:

1. 👤 Mani reviews and approves the push of `mcp/`, `Dockerfile`,
   `fly.toml`, `docs/` to `github.com/Mandy8639/reliable-gate`.
2. 🤖/👤 On GitHub: repo **Settings → Pages → Build and deployment →
   Deploy from a branch → `main` / `/docs`**.
3. Verify `https://mandy8639.github.io/reliable-gate/` returns 200
   and renders the 6-step flow before calling the demo live.

## If something breaks

- App won't start: `fly logs` — the server prints its bind line and
  paths on startup; a missing volume mount shows up as a `/data`
  write error.
- Holds lost after a restart: check `fly volumes list` — the machine
  must be on the machine that has `reliable_gate_data` attached
  (single-volume, single-machine design in v1).
- Roll back a bad deploy: `fly releases` then
  `fly deploy --image <previous-image>`, or stop with
  `fly machine stop` — never delete the volume; it holds the state.
