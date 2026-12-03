# Reliable Gate — Benchmark

Measured Dec 3, 2026 with `evals/benchmark_gate.py` (added the same
day). Two consecutive runs are recorded because the machine is a
shared-CPU VM and the numbers move between runs; treat them as an
order of magnitude, not a promise.

**Scope — read before quoting:** this is a local, single-process
micro-benchmark of the Python library only (Python 3.12.3). It does
**not** include the MCP server's network round-trip, Fly.io hosting,
or any client overhead, and it is not production latency.

| Path | Calls | Calls/sec | Mean | p50 | p95 | p99 |
|---|---:|---:|---:|---:|---:|---:|
| Gate.decide() over the frozen 18-case set × 500 — run 1 | 9,000 | 184,201 | 5.43 µs | 5.04 µs | 7.09 µs | 14.19 µs |
| Gate.decide() over the frozen 18-case set × 500 — run 2 | 9,000 | 209,640 | 4.77 µs | 4.93 µs | 5.31 µs | 12.29 µs |
| Hold lifecycle (create + approve + resume, file-backed) × 300 — run 1 | 300 | 2,358 | 424.11 µs | 394.77 µs | 714.20 µs | 1,070.67 µs |
| Hold lifecycle (create + approve + resume, file-backed) × 300 — run 2 | 300 | 3,288 | 304.16 µs | 275.94 µs | 427.54 µs | 701.66 µs |

What the numbers say:

- A gate decision costs single-digit microseconds — roughly
  185k–210k decisions/sec in-process. The gate is never the
  bottleneck in an agent loop; the model call it guards is orders of
  magnitude slower.
- The hold lifecycle costs ~0.3–0.4 ms per full cycle, dominated by
  its three atomic file writes (persist on create, on the
  EXECUTING mark, and on EXECUTED). That cost is the price of the
  at-most-once guarantee in ADR-0002, paid only on HOLDs, never on
  ALLOWs.

Reproduce: `python3 -m evals.benchmark_gate --rounds 500 --cycles 300`
