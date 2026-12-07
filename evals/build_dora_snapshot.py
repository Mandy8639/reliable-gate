"""Build docs/dora-snapshot.json from this repo's own history.

    python3 -m evals.build_dora_snapshot

Computes the four DORA-style metrics for THIS repository from two
sources that actually exist for it: the git history of main
(`git log`) and the GitHub Actions run history of the Tests
workflow on main (`gh run list`, read at generation time). The
results are baked into docs/dora-snapshot.json; the demo page
renders that frozen snapshot and makes no live calls.

Definitions (also recorded inside the snapshot, next to the
numbers, so the page cannot show a number without its meaning):

- Deployment: a commit landing on main. The GitHub Pages demo in
  docs/ redeploys on push to main, so a main commit is the unit
  that ships here. Deployment frequency is main commits per week
  over the observed window (first to last commit).
- Lead time: for each Tests run on main whose head SHA is a known
  commit, the time from that commit's author timestamp to the
  run's completion. Reported as the median. This measures commit
  to verified (CI-complete), which is what this repo can observe;
  it is not a pull-request lead time (this repo lands by direct
  push, there are no PR timestamps to measure).
- Change failure rate: Tests runs on main that completed with
  conclusion "failure", divided by all completed Tests runs on
  main in the fetched history.
- MTTR: for each failed Tests run on main that is followed by a
  successful one, the time from the failed run's completion to
  the next successful run's completion. Reported as the median;
  failures with no later success are counted as unrecovered and
  excluded from the median.

Requires the gh CLI, authenticated, run inside the repo clone.
"""
from __future__ import annotations

import json
import statistics
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "dora-snapshot.json"
WORKFLOW = "tests.yml"
RUN_LIMIT = 100


def parse_ts(text: str) -> datetime:
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


def git_commits() -> list[dict]:
    proc = subprocess.run(
        ["git", "log", "--format=%H%x09%aI", "HEAD"],
        cwd=ROOT, capture_output=True, text=True)
    if proc.returncode != 0:
        raise SystemExit(f"git log failed: {proc.stderr.strip()}")
    commits = []
    for line in proc.stdout.splitlines():
        sha, ts = line.split("\t")
        commits.append({"sha": sha, "at": parse_ts(ts)})
    commits.sort(key=lambda c: c["at"])
    return commits


def ci_runs() -> list[dict]:
    proc = subprocess.run(
        ["gh", "run", "list", "--branch", "main",
         "--workflow", WORKFLOW, "--limit", str(RUN_LIMIT),
         "--json", "databaseId,headSha,conclusion,status,"
                    "createdAt,updatedAt"],
        cwd=ROOT, capture_output=True, text=True)
    if proc.returncode != 0:
        raise SystemExit(f"gh run list failed: {proc.stderr.strip()}")
    runs = [r for r in json.loads(proc.stdout)
            if r["status"] == "completed"]
    for r in runs:
        r["created"] = parse_ts(r["createdAt"])
        r["updated"] = parse_ts(r["updatedAt"])
    runs.sort(key=lambda r: r["created"])
    return runs


def hours(seconds: float) -> float:
    return round(seconds / 3600, 2)


def main() -> int:
    commits = git_commits()
    runs = ci_runs()
    by_sha = {c["sha"]: c for c in commits}

    first, last = commits[0]["at"], commits[-1]["at"]
    window_days = max((last - first).total_seconds() / 86400, 1 / 24)
    deployments_per_week = round(len(commits) / (window_days / 7), 2)

    lead_samples = []
    for r in runs:
        commit = by_sha.get(r["headSha"])
        if commit:
            lead_samples.append(
                (r["updated"] - commit["at"]).total_seconds())
    lead_median_h = (hours(statistics.median(lead_samples))
                     if lead_samples else None)

    failed = [r for r in runs if r["conclusion"] == "failure"]
    cfr = round(len(failed) / len(runs), 4) if runs else None

    recoveries = []
    unrecovered = 0
    for i, r in enumerate(runs):
        if r["conclusion"] != "failure":
            continue
        nxt = next((s for s in runs[i + 1:]
                    if s["conclusion"] == "success"), None)
        if nxt:
            recoveries.append(
                (nxt["updated"] - r["updated"]).total_seconds())
        else:
            unrecovered += 1
    mttr_median_h = (hours(statistics.median(recoveries))
                     if recoveries else None)

    snapshot = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "generated_from": (
            "git log of this repository plus `gh run list` for "
            "the Tests workflow on main, read at generation time "
            "by evals/build_dora_snapshot.py. Frozen snapshot: "
            "the demo page renders this file and makes no live "
            "calls, so the numbers age until the snapshot is "
            "regenerated."),
        "window": {
            "first_commit": first.isoformat(),
            "last_commit": last.isoformat(),
            "ci_runs_fetched": len(runs),
            "ci_run_limit": RUN_LIMIT,
        },
        "definitions": {
            "deployment_frequency": (
                "A deployment is a commit landing on main: the "
                "GitHub Pages demo in docs/ redeploys on push to "
                "main. Frequency is main commits per week over "
                "the observed window."),
            "lead_time": (
                "Median time from a commit's author timestamp to "
                "the completion of the Tests CI run for that exact "
                "commit (matched by head SHA): commit to verified. "
                "This repo lands by direct push, so no pull "
                "request lead time exists to measure."),
            "change_failure_rate": (
                "Tests workflow runs on main that completed with "
                "conclusion failure, divided by all completed "
                "Tests runs on main in the fetched history."),
            "mttr": (
                "Median time from a failed Tests run's completion "
                "to the next successful Tests run's completion on "
                "main. Failures with no later success in the "
                "window are counted as unrecovered and excluded "
                "from the median."),
        },
        "metrics": {
            "deployment_frequency": {
                "deployments": len(commits),
                "per_week": deployments_per_week,
            },
            "lead_time": {
                "median_hours": lead_median_h,
                "samples": len(lead_samples),
            },
            "change_failure_rate": {
                "rate": cfr,
                "failed_runs": len(failed),
                "total_runs": len(runs),
            },
            "mttr": {
                "median_hours": mttr_median_h,
                "recovered_failures": len(recoveries),
                "unrecovered_failures": unrecovered,
            },
        },
        "caveat": (
            "These are delivery metrics for a one-person demo "
            "repository with a short history, computed from the "
            "repo's own git and CI records. They describe this "
            "repo's habits, not a production service's DORA "
            "profile."),
    }
    OUT.write_text(json.dumps(snapshot, indent=2) + "\n")
    m = snapshot["metrics"]
    print(f"wrote {OUT}")
    print(f"  deployments: {m['deployment_frequency']['deployments']} "
          f"({m['deployment_frequency']['per_week']}/week)")
    print(f"  lead time median: {m['lead_time']['median_hours']}h "
          f"over {m['lead_time']['samples']} matched runs")
    print(f"  change failure rate: {m['change_failure_rate']['rate']} "
          f"({m['change_failure_rate']['failed_runs']}/"
          f"{m['change_failure_rate']['total_runs']} runs)")
    print(f"  mttr median: {m['mttr']['median_hours']}h "
          f"({m['mttr']['recovered_failures']} recovered, "
          f"{m['mttr']['unrecovered_failures']} unrecovered)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
