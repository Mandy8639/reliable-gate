"""Long-Horizon Oversight Pack demo (SYNTHETIC tasks).

    python3 demo_longhorizon.py

Runs the frozen SYNTHETIC task suite twice — baseline runtime vs
fixed runtime (bounded retry, checkpoint resume, decomposition,
oversight approval) — and prints the measured A/B delta, the
oversight queue for the fixed arm, and the stuck classification of
the baseline failures. All tasks are synthetic; the delta is a
frozen-suite result on synthetic data, not a production or
real-user result.
"""
from __future__ import annotations

import json
from pathlib import Path

from reliable_gate.longhorizon import ALL_FIXES, run_task_suite

CASES = (Path(__file__).resolve().parent
         / "evals" / "longhorizon_cases.json")


def main() -> int:
    doc = json.loads(CASES.read_text())
    tasks = doc["tasks"]
    baseline = run_task_suite(tasks, frozenset())
    fixed = run_task_suite(tasks, ALL_FIXES)
    print("Long-Horizon Oversight Pack - SYNTHETIC task suite")
    print("=" * 60)
    for task, b, f in zip(tasks, baseline, fixed):
        print(f"\n{task['id']}")
        print(f"  baseline: {'SUCCESS' if b.success else 'FAIL (' + str(b.failure) + ', stuck=' + b.stuck_class + ')'}")
        print(f"  fixed:    {'SUCCESS' if f.success else 'FAIL (' + str(f.failure) + ')'}"
              f"  retries={f.retries} resumes={f.resumes} "
              f"decompositions={f.decompositions}")
        for item in f.queue:
            print(f"  oversight queue: step {item['step']} "
                  f"{item['tool']} [{item['kind']}] "
                  f"{item['reason_code']}"
                  f"{' - approved' if item.get('approved') else ''}")
    b_wins = sum(r.success for r in baseline)
    f_wins = sum(r.success for r in fixed)
    print("\n" + "=" * 60)
    print(f"Measured A/B on this frozen SYNTHETIC suite: "
          f"baseline {b_wins}/{len(tasks)} -> fixed {f_wins}/{len(tasks)} "
          f"({f_wins / len(tasks) - b_wins / len(tasks):+.0%})")
    print("Residual failures stay failed by design: an error beyond "
          "the retry bound, a loop with no decomposition, and a "
          "blocked injected instruction (no fix overrides a BLOCK).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
