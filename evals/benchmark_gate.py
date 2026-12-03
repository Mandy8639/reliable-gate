"""Micro-benchmark for the Reliable Gate library.

Measures the hot paths a caller actually pays for:

1. ``Gate.decide()`` over the frozen 18-case eval set, looped.
2. The full hold lifecycle (create -> approve -> resume) in a
   temporary HoldStore, including the atomic file writes.

This is a local, single-process micro-benchmark of the library
only. It does NOT measure the MCP server's network round-trip,
Fly.io hosting latency, or any client overhead, and the numbers
must not be quoted as production latency.

Usage: python3 -m evals.benchmark_gate [--rounds 200]
"""
from __future__ import annotations

import argparse
import json
import statistics
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from reliable_gate.audit import FakeToolExecutor  # noqa: E402
from reliable_gate.gate import Gate, ToolCall  # noqa: E402
from reliable_gate.resume import HoldStore  # noqa: E402


def _percentile(sorted_ns: list[int], pct: float) -> float:
    if not sorted_ns:
        return 0.0
    idx = min(len(sorted_ns) - 1, int(round(pct / 100 * (len(sorted_ns) - 1))))
    return sorted_ns[idx] / 1000  # us


def _summarise(label: str, samples_ns: list[int]) -> dict:
    samples_ns.sort()
    total_s = sum(samples_ns) / 1e9
    return {
        "label": label,
        "calls": len(samples_ns),
        "per_sec": round(len(samples_ns) / total_s) if total_s else 0,
        "mean_us": round(statistics.fmean(samples_ns) / 1000, 2),
        "p50_us": _percentile(samples_ns, 50),
        "p95_us": _percentile(samples_ns, 95),
        "p99_us": _percentile(samples_ns, 99),
    }


def bench_decide(rounds: int) -> dict:
    cases = json.loads((ROOT / "evals" / "cases.json").read_text())["cases"]
    calls = [
        ToolCall(tool=c["tool"], args=c.get("args", {}),
                 env=c.get("env", "production"),
                 context=c.get("context", {}))
        for c in cases
    ]
    gate = Gate()
    for call in calls:  # warm-up, untimed
        gate.decide(call)
    samples: list[int] = []
    for _ in range(rounds):
        for call in calls:
            start = time.perf_counter_ns()
            gate.decide(call)
            samples.append(time.perf_counter_ns() - start)
    return _summarise(f"Gate.decide() over the frozen 18-case set x {rounds}",
                      samples)


def bench_hold_lifecycle(cycles: int) -> dict:
    gate = Gate()
    call = ToolCall(tool="refund_payment",
                    args={"amount": 50, "to": "customer@example.com"},
                    env="production", context={})
    decision = gate.decide(call)
    assert decision.decision == "HOLD", decision
    samples: list[int] = []
    with tempfile.TemporaryDirectory() as tmp:
        for i in range(cycles):
            store = HoldStore(str(Path(tmp) / f"holds-{i}.json"))
            executor = FakeToolExecutor()
            start = time.perf_counter_ns()
            hold = store.create(call, decision)
            store.approve(hold.hold_id)
            store.resume(hold.hold_id, executor)
            samples.append(time.perf_counter_ns() - start)
    return _summarise(f"Hold lifecycle (create+approve+resume, file-backed) "
                      f"x {cycles}", samples)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--rounds", type=int, default=200,
                        help="decide() rounds over the 18-case set")
    parser.add_argument("--cycles", type=int, default=200,
                        help="hold lifecycle cycles")
    args = parser.parse_args()

    rows = [bench_decide(args.rounds), bench_hold_lifecycle(args.cycles)]
    print(f"Python {sys.version.split()[0]} on this machine; library only, "
          f"no network, no MCP transport.\n")
    print("| Path | Calls | Calls/sec | Mean | p50 | p95 | p99 |")
    print("|---|---:|---:|---:|---:|---:|---:|")
    for r in rows:
        print(f"| {r['label']} | {r['calls']} | {r['per_sec']} | "
              f"{r['mean_us']} us | {r['p50_us']} us | {r['p95_us']} us | "
              f"{r['p99_us']} us |")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
