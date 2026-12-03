# ADR-0003: Single-instance server, state on one volume

**Status:** Accepted (Phase 2 hosting, Dec 2026; still in force at v0.3.1)

## Context

Hold state must survive restarts and must never diverge: two server
instances holding different copies of `holds.json` could each resume
the same approved hold. A distributed store (hosted Postgres, Redis)
would solve that but adds cost, credentials, and operational surface
to a $0-eval, ~$3–6/month side deployment.

## Decision

The MCP server runs as exactly one always-on Fly machine
(`auto_stop_machines = false`, `min_machines_running = 1`), with all
state — holds, audit log, vault database — on one persistent Fly
volume. A threading lock serialises state changes inside the
process.

## Consequences

- Resume-after-approval is safe without any distributed-systems
  machinery, and persistence is provable (the parity suite restarts
  the server and checks holds and vault records survive).
- The server cannot scale horizontally in this form. If real usage
  ever needs a second instance, this ADR must be revisited and the
  hold store moved to a transactional database first — scaling out
  before that move would break ADR-0002's guarantee.
