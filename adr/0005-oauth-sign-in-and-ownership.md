# ADR-0005: OAuth sign-in and per-owner records (v0.4)

**Status:** Accepted (v0.4.0, Dec 2026). Supersedes ADR-0004.

## Context

Anthropic's directory review of v0.3 (follow-up, Dec 8, 2026)
required sign-in before listing: an unguessable `vault_id` or
`hold_id` is a bearer secret, not an owner account, so anyone who
learned one of those strings could read or delete the records.
ADR-0004 had already named OAuth/accounts as the required next step
before real usage; the review made it a listing blocker.

## Decision

The server is its own OAuth 2.1 authorization server, built on the
MCP Python SDK's provider protocol (`mcp/auth_provider.py`):

- Dynamic Client Registration (RFC 7591) at `/register`,
  authorization-code flow with PKCE S256 at `/authorize` and
  `/token`, refresh-token rotation, revocation at `/revoke`, and
  the RFC 8414 / RFC 9728 discovery documents. The SDK's handlers
  verify the PKCE verifier, redirect URI, and code expiry.
- Sign-in is single-tenant: one owner account, configured through
  the environment (`RELIABLE_GATE_OWNER_USERNAME` /
  `RELIABLE_GATE_OWNER_PASSWORD`, host secrets; never hardcoded,
  never logged). `/authorize` redirects the browser to the server's
  own login page; a correct sign-in mints a code whose token
  subject is the owner.
- Clients, codes, and tokens live in memory. A restart means
  clients re-register and the owner signs in again; holds and
  vault records persist on disk as before.
- Every vault record and share entry carries an `owner` column
  (the token subject, stamped at creation), and every store query
  is scoped by owner AND `vault_id`. The `vault_id` survives as a
  namespace label inside the account; the same label under another
  account is a different vault.
- Holds have no owner field in the frozen core store, so ownership
  lives in a server-layer sidecar (`mcp/ownership.py`):
  `hold_id -> subject`, stamped by `evaluate_tool_call` at creation
  (first stamp wins) and checked before approve / decline / resume.
  The executor that runs a resumed vault action is constructed per
  resume with the owner's subject, and the store re-checks it.
- Pre-v0.4 records, shares, and holds carry no owner. At startup
  they are claimed by the configured owner subject (a single-tenant
  migration; already-owned rows are never reassigned). Until
  claimed, an ownerless row matches nobody.
- With no owner credentials configured, the server runs in a
  local-dev mode under one implicit subject (`local-dev`) and
  prints a warning at startup. Ownership checks still run end to
  end in that mode; it exists for local tests and must never be
  deployed.
- Gate verdicts are untouched: the `reliable_gate/` core is
  unchanged, and auth wraps access to records and holds, never the
  decision logic.

## Consequences

- The privacy and terms pages now describe sign-in and per-account
  ownership instead of the vault_id-as-password trade-off.
- Deploying v0.4 requires two Fly secrets and the public-URL env
  (see `mcp/DEPLOY.md`); without the secrets the server would start
  in local-dev mode, which the startup banner calls out.
- Multi-user accounts remain out of scope: the directory listing
  needs an owner account, and this server has exactly one user.
  If that ever changes, the provider is the only component that
  needs to grow (a real user store behind `complete_login`).
