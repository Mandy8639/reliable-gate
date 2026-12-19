# ADR-0006: Multi-user accounts and persistent OAuth state (v0.5)

**Status:** Accepted (v0.5.0, Dec 2026). Supersedes the single-tenant
parts of ADR-0005.

## Context

v0.4 had exactly one sign-in account (the owner, from two Fly
secrets). That passed as "sign-in" but left a public directory
listing unusable by anyone else: every user who installed it reached
a login page for someone else's account. OpenAI's submission guide
also asks for a dedicated, permanent reviewer test account with
sample data that works without MFA, email codes, or sign-up.

v0.4 also kept registered OAuth clients and tokens in memory. ChatGPT
registers a client once per connection (DCR) and reuses it, so any
restart or deploy would leave connections with an `invalid_client`
error until reconnected. Fly metrics showed no restart between the
Dec 9 deploy and Dec 18, so this did not cause the Dec 18 ChatGPT
rejection (that was the v0.3.3 package declaring `auth: none`), but
it would break every user on the first restart.

The core hold store keys holds by a content hash of the call. With
one user that meant re-running a finished call returned the old
EXECUTED hold; with many users it meant two users evaluating the
same call shared one hold that only the first could approve.

## Decision

- **Accounts** (`mcp/accounts.py`, SQLite on the existing volume):
  self-serve sign-up from the OAuth sign-in page; username plus
  password, no email; passwords stored only as salted scrypt hashes.
  New users get a random immutable subject (`u_<hex>`).
- **Seeded accounts:** the owner keeps `subject = username` (exactly
  how v0.4 stamped the owner's data, so nothing migrates). A reviewer
  account is seeded from `RELIABLE_GATE_REVIEWER_*` secrets with
  three sample vault records in `review-demo`. Seeded accounts cannot
  be deleted through the self-serve page.
- **Persistence:** DCR clients and access/refresh tokens live in the
  same SQLite file; tokens only as SHA-256 hashes. Codes and
  in-flight sign-in state stay in memory (10-minute lifetimes).
- **Holds per owner:** the server layer salts the stored call's
  context with a digest of the owner, plus a sequence number once a
  hold is EXECUTED or DECLINED. Verdicts are unchanged (decided on the
  caller's real context); only the hold record differs. A pending or
  stuck EXECUTING hold is returned as-is, never bypassed.
- **Abuse limits:** in-memory rate limits (sign-in 20/IP and
  10/username per 15 min; sign-up 10/IP per hour, 200/day overall),
  a user cap (`RELIABLE_GATE_MAX_USERS`, default 1000), and per-user
  quotas (200 records, 20,000 characters per record, 500 holds).
- **Account deletion** at `/account/delete` (password + typing
  DELETE): deletes the user's vault records and shares, revokes their
  tokens, and releases their holds (tombstoned, so they can never be
  approved or resumed, and never re-claimed).
- **Request log:** one line per request with method, path (no query
  string), status, `Fly-Client-IP`, and User-Agent, so reviewer
  traffic can be told apart from crawlers.

## Rejected

- **Hosted identity provider.** It would also bring password reset
  and CIMD, but it means re-keying the owner's data to the provider's
  subject, rewriting the auth tests, and adding a vendor to the
  privacy policy. The data model was already per-owner; only
  provisioning was single-tenant.
- **Anonymous ("mixed") gate tools.** A verdict-only anonymous path
  never shows the hold, approve, and resume flow that is the product.

## Consequences

- No password reset (no email on file). Disclosed on the sign-up
  page and in the privacy policy.
- Hold records and audit entries are not deleted with an account
  (the core hold store is frozen); disclosed in the privacy policy.
- The SDK's authorization-server metadata lists only secret-based
  token auth methods, but it accepts public (`none`) clients at
  registration and at the token endpoint; covered by
  `mcp/test_multiuser.py`.
