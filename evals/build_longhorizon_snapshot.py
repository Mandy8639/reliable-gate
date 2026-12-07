"""Build docs/longhorizon-snapshot.json from real runs.

    python3 -m evals.build_longhorizon_snapshot

Runs the frozen Long-Horizon suite (SYNTHETIC tasks) in both A/B
arms, captures the fixed arm's oversight console (every queue item
from every run), a usage readout aggregated from the actual run
records, and two showcase runs step by step. Every number is a
real return value from that code, nothing is hand-written. The
snapshot is also injected into docs/index.html (the
longhorizon-data script block) so the GitHub Pages demo renders
frozen data and makes no live calls.

All tasks are SYNTHETIC. The A/B delta is a frozen-suite result
on synthetic tasks — not production, not real users.
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from reliable_gate.longhorizon import ALL_FIXES, run_task_suite  # noqa: E402
from evals.run_longhorizon_eval import run_suite  # noqa: E402

OUT = ROOT / "docs" / "longhorizon-snapshot.json"
INDEX = ROOT / "docs" / "index.html"
CASES = ROOT / "evals" / "longhorizon_cases.json"
SHOWCASE = ("lh-t07-interrupt-resume", "lh-t12-bulk-hold-plus-flaky")


def _unit_tests() -> str:
    proc = subprocess.run(
        [sys.executable, "-m", "unittest", "discover", "-s", "tests"],
        capture_output=True, text=True, cwd=ROOT)
    m = re.search(r"Ran (\d+) tests", proc.stderr)
    ran = m.group(1) if m else "?"
    ok = "OK" in proc.stderr
    return f"{ran}/{ran}" if ok else f"{ran} ran, NOT OK"


def main() -> int:
    results, summaries = run_suite()
    doc = json.loads(CASES.read_text())
    tasks = doc["tasks"]
    baseline = run_task_suite(tasks, frozenset())
    fixed = run_task_suite(tasks, ALL_FIXES)

    console = []
    for task, res in zip(tasks, fixed):
        for item in res.queue:
            console.append({"task": task["id"], **item})
    total_steps = sum(len(r.records) for r in fixed)
    holds = sum(1 for r in fixed for rec in r.records
                if rec["decision"] == "HOLD")
    blocks = sum(1 for r in fixed for rec in r.records
                 if rec["decision"] == "BLOCK")
    readout = {
        "tasks_run": len(tasks),
        "total_steps": total_steps,
        "holds": holds,
        "blocks": blocks,
        "queue_items": len(console),
        "missed_irreversible_failures":
            summaries["oversight"]["total_missed_irreversible"],
        "successes_baseline": sum(r.success for r in baseline),
        "successes_fixed": sum(r.success for r in fixed),
        "retries": sum(r.retries for r in fixed),
        "resumes": sum(r.resumes for r in fixed),
        "decompositions": sum(r.decompositions for r in fixed),
    }
    showcase = []
    for task, res in zip(tasks, fixed):
        if task["id"] in SHOWCASE:
            showcase.append({
                "task": task["id"], "title": task["title"],
                "success": res.success,
                "records": res.records, "queue": res.queue,
                "executions": res.executions,
            })
    t = summaries["tasks"]
    o = summaries["oversight"]
    stuck = summaries["stuck"]["per_class"]
    snapshot = {
        "captured_at": datetime.now(timezone.utc).isoformat(),
        "captured_from": (
            "Local run of reliable_gate.longhorizon over the frozen "
            "SYNTHETIC task suite via evals/build_longhorizon_"
            "snapshot.py. Every response is a real return value from "
            "that code - nothing is hand-written. All tasks and "
            "traces are SYNTHETIC: no real users, no real systems, "
            "no model calls. The A/B delta is a frozen-suite result "
            "on synthetic tasks."),
        "scorecard": {
            "suite": (f"{summaries['total']['passed']}/"
                      f"{summaries['total']['total']} frozen cases"),
            "tasks_ab": (f"baseline {t['baseline']} -> fixed "
                         f"{t['fixed']} on synthetic tasks"),
            "stuck_classifier": "; ".join(
                f"{c} P{m['precision']:.2f}/R{m['recall']:.2f}"
                for c, m in sorted(stuck.items())),
            "oversight": (f"{o['total_queued']}/{o['total_steps']} "
                          f"steps queued, {o['total_missed_irreversible']} "
                          "missed irreversible"),
            "unit_tests": _unit_tests(),
            "caveat": (
                "The Long-Horizon suite is frozen, synthetic and "
                "self-authored. It proves the runtime, classifier "
                "and oversight queue implement their stated rules "
                "on synthetic long-horizon tasks - not production "
                "behaviour, not real-user outcomes, and not any "
                "employer's systems."),
        },
        "readout": readout,
        "console": console,
        "showcase": showcase,
    }
    OUT.write_text(json.dumps(snapshot, indent=2) + "\n")

    html = INDEX.read_text()
    pattern = re.compile(
        r'(<script id="longhorizon-data" type="application/json">)'
        r".*?(</script>)", re.S)
    if not pattern.search(html):
        raise SystemExit("longhorizon-data script block not found "
                         "in docs/index.html")
    html = pattern.sub(lambda m: m.group(1) + "\n"
                       + json.dumps(snapshot, indent=2) + "\n"
                       + m.group(2), html, count=1)
    INDEX.write_text(html)
    print(f"wrote {OUT} - suite {snapshot['scorecard']['suite']}, "
          f"A/B {readout['successes_baseline']} -> "
          f"{readout['successes_fixed']}, queue {len(console)} items, "
          f"unit tests {snapshot['scorecard']['unit_tests']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
