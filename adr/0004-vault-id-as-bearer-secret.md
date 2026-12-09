# ADR-0004: Gate Vault isolation by caller-supplied vault_id, no OAuth in v0.3

**Status:** Superseded by ADR-0005 (v0.4.0, Dec 2026). Was: Accepted (v0.3.0, Dec 2026) — known limitation, revisit before any growth in real usage

## Context

Anthropic's directory review of v0.2 found that resumed holds ran
only against a fake executor, making the server a demonstration
rather than a connector that does real work on a user's own data.
v0.3 answered that with the Gate Vault: real records a caller
creates, lists, and — only through the gate — deletes or shares.
That needed per-caller isolation immediately, while full OAuth would
have delayed the resubmission and added an account system the
project otherwise does not have.

## Decision

Isolation is by a caller-supplied `vault_id` string, supplied on
every vault call. It is the only thing separating one caller's
records from another's. A record that is missing **or belongs to
another vault** returns the identical "not found" answer, so the API
does not leak which vaults or records exist. Share entries use
unguessable tokens generated with the `secrets` module.

## Consequences

- The privacy page states the trade-off plainly: choose an
  unguessable vault_id and treat it like a password.
- This is a bearer-secret design, not authentication. It is
  acceptable for a free, no-accounts connector holding user-created
  notes; it would **not** be acceptable for sensitive data, and
  adding OAuth/accounts is the required next step before encouraging
  anyone to store anything that matters in the Vault.
- Cross-vault isolation is covered by unit tests and by the parity
  suite.
