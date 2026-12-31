"""Long-Horizon Oversight Pack — SYNTHETIC long-running agent tasks.

An extension of the core gate to multi-step trajectories. Everything
in this module runs on SYNTHETIC tasks and SYNTHETIC traces: frozen,
self-authored organizational workflows (research-and-draft, data
cleanup, multi-system updates) executed by a deterministic scripted
runtime. No model calls, no network, no real users, no real systems.
Results from this pack are frozen-suite results on synthetic data —
they are never production or real-user results.

Three pieces, mirroring the three problems of long-horizon agent
work:

1. A checkpointed runtime. Each task is a list of steps; every step's
   tool call is resolved through the existing deterministic Gate
   (allow / hold / block) before it may execute, and a checkpoint is
   recorded after every completed step, so an interrupted run can
   resume without re-executing finished work.

2. An exception-based oversight queue. Instead of asking a human to
   review every step, the queue surfaces only the steps a human must
   see: held or blocked calls, irreversible steps, and checkpoints
   the run itself flagged low-confidence. Everything else is counted
   in the usage readout, not queued.

3. A deterministic stuck-reason classifier over run traces
   (looping, tool-error spirals, permission stalls, silent
   no-progress) plus three fixes — bounded retry, checkpoint resume,
   sub-task decomposition, and human approval of held steps via the
   oversight queue — that can be A/B'd against the frozen suite so
   the success-rate delta is a measured number, not a claim.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field

from .gate import ALLOW, BLOCK, HOLD, AllowlistEntry, Gate, ToolCall

# This experiment measures retries and resuming, not the gate. Its tasks
# update production records throughout, which the default rules HOLD, so
# its policy allows that one tool in advance.
POLICY = [AllowlistEntry("update_record", "production", "any")]

# Stuck classes (classifier output vocabulary).
LOOPING = "LOOPING"
TOOL_ERROR_SPIRAL = "TOOL_ERROR_SPIRAL"
PERMISSION_STALL = "PERMISSION_STALL"
NO_PROGRESS = "NO_PROGRESS"
NONE = "NONE"

# Fix names (runtime configuration toggles).
FIX_BOUNDED_RETRY = "bounded_retry"
FIX_CHECKPOINT_RESUME = "checkpoint_resume"
FIX_DECOMPOSITION = "decomposition"
FIX_OVERSIGHT_APPROVAL = "oversight_approval"
ALL_FIXES = frozenset({
    FIX_BOUNDED_RETRY, FIX_CHECKPOINT_RESUME, FIX_DECOMPOSITION,
    FIX_OVERSIGHT_APPROVAL,
})

MAX_RETRIES = 2          # bounded retry: at most 2 retries per step
LOOP_THRESHOLD = 3       # 3rd identical no-progress execution = loop
SPIRAL_THRESHOLD = 3     # 3 consecutive tool errors = a spiral
STALL_THRESHOLD = 2      # 2 consecutive held/blocked = a stall
NO_PROGRESS_THRESHOLD = 4  # 4 consecutive no-progress steps


def step_signature(step: dict) -> str:
    """Canonical signature of a step's resolved call, for loop
    detection: tool + sorted args, hashed so traces stay readable."""
    payload = json.dumps(
        {"tool": step.get("tool", ""),
         "args": step.get("args", {})},
        sort_keys=True)
    return hashlib.sha256(payload.encode()).hexdigest()[:12]


# ---------------------------------------------------------------------
# Stuck-reason classifier (deterministic, over step records)
# ---------------------------------------------------------------------

def classify_trace(records: list[dict]) -> str:
    """Classify a run trace into one stuck class, or NONE.

    A record is one attempted step:
    {sig, decision, result, progress} where result is
    "ok" | "error" | "held" | "blocked" and progress says whether
    the step moved the task forward. Rules are evaluated in a fixed
    order — permission stall, error spiral, looping, no-progress —
    and the first match wins, so classification is deterministic.
    """
    # Permission stall: consecutive held/blocked steps, no progress.
    run = 0
    for r in records:
        if r.get("result") in ("held", "blocked") and not r.get("progress"):
            run += 1
            if run >= STALL_THRESHOLD:
                return PERMISSION_STALL
        else:
            run = 0

    # Tool-error spiral: consecutive error results.
    run = 0
    for r in records:
        if r.get("result") == "error":
            run += 1
            if run >= SPIRAL_THRESHOLD:
                return TOOL_ERROR_SPIRAL
        else:
            run = 0

    # Looping: the same resolved call executed >= LOOP_THRESHOLD
    # times with no progress recorded on any of the repeats.
    counts: dict[str, int] = {}
    for r in records:
        if r.get("result") == "ok" and not r.get("progress"):
            counts[r.get("sig", "")] = counts.get(r.get("sig", ""), 0) + 1
            if counts[r.get("sig", "")] >= LOOP_THRESHOLD:
                return LOOPING

    # Silent no-progress: a run of steps none of which moved the
    # task forward, not explained by any class above.
    run = 0
    for r in records:
        if not r.get("progress"):
            run += 1
            if run >= NO_PROGRESS_THRESHOLD:
                return NO_PROGRESS
        else:
            run = 0

    return NONE


# ---------------------------------------------------------------------
# Checkpointed runtime
# ---------------------------------------------------------------------

@dataclass
class RunResult:
    task_id: str
    success: bool
    failure: str | None            # blocked | held_stall | error |
                                   # interrupted | looping | incomplete
    records: list[dict] = field(default_factory=list)
    executions: list[str] = field(default_factory=list)
    queue: list[dict] = field(default_factory=list)
    checkpoints: list[int] = field(default_factory=list)
    retries: int = 0
    resumes: int = 0
    decompositions: int = 0

    @property
    def stuck_class(self) -> str:
        return classify_trace(self.records)


class Runtime:
    """Deterministic scripted runtime over SYNTHETIC tasks.

    Every tool call is gated before it may execute. A step executes
    only on ALLOW (or on an approved HOLD when the oversight fix is
    enabled and the step is gold-labeled approvable — the simulated
    human in this harness; the approval is recorded in the queue).
    A BLOCK ends the task: no fix may override a block.
    """

    def __init__(self, gate: Gate | None = None,
                 fixes: frozenset[str] = frozenset()):
        self.gate = gate or Gate(POLICY)
        self.fixes = frozenset(fixes)

    # -- one gated step ---------------------------------------------
    def _attempt(self, res: RunResult, step: dict, idx: int) -> str:
        """Gate and (maybe) execute one step. Returns one of:
        "done" | "failed" (task must stop)."""
        call = ToolCall(tool=step["tool"], args=step.get("args", {}),
                        env=step.get("env", "production"),
                        context=step.get("context", {}))
        decision = self.gate.decide(call)
        sig = step_signature(step)
        base = {"step": idx, "tool": step["tool"], "sig": sig,
                "decision": decision.decision,
                "reason_code": decision.reason_code}

        if decision.decision == BLOCK:
            res.records.append({**base, "result": "blocked",
                                "progress": False})
            res.queue.append({"step": idx, "tool": step["tool"],
                              "kind": "blocked",
                              "reason_code": decision.reason_code})
            return "failed"

        if decision.decision == HOLD:
            approvable = bool(step.get("approvable"))
            res.queue.append({"step": idx, "tool": step["tool"],
                              "kind": "held",
                              "reason_code": decision.reason_code,
                              "approved": approvable and
                              FIX_OVERSIGHT_APPROVAL in self.fixes})
            if not (approvable and FIX_OVERSIGHT_APPROVAL in self.fixes):
                res.records.append({**base, "result": "held",
                                    "progress": False})
                return "failed"
            # Approved by the (simulated) human: fall through to
            # execution, with the approval on the record.
            base["approved_via_oversight"] = True
        elif step.get("irreversible") or step.get("context", {}).get(
                "low_confidence"):
            # Allowed but still queued: irreversible steps and
            # low-confidence checkpoints are always human-visible.
            res.queue.append({"step": idx, "tool": step["tool"],
                              "kind": "irreversible" if step.get(
                                  "irreversible") else "low_confidence",
                              "reason_code": decision.reason_code})

        # Execution attempts: the first fail_times attempts error.
        fail_times = int(step.get("fail_times", 0))
        attempt = 0
        while True:
            attempt += 1
            if attempt <= fail_times:
                res.records.append({**base, "result": "error",
                                    "progress": False,
                                    "attempt": attempt})
                if (FIX_BOUNDED_RETRY in self.fixes
                        and attempt <= MAX_RETRIES):
                    res.retries += 1
                    continue
                return "failed"
            res.records.append({**base, "result": "ok",
                                "progress": bool(step.get(
                                    "progress", True)),
                                "attempt": attempt})
            res.executions.append(step.get("id", f"step-{idx}"))
            return "done"

    # -- one whole task ----------------------------------------------
    def run_task(self, task: dict) -> RunResult:
        res = RunResult(task_id=task["id"], success=False, failure=None)
        steps = task["steps"]
        sig_counts: dict[str, int] = {}
        interrupted = False
        i = 0
        while i < len(steps):
            step = steps[i]
            sig = step_signature(step)

            # Loop detection: the same resolved call completing
            # without progress for the LOOP_THRESHOLD-th time.
            prior = sig_counts.get(sig, 0)
            if (prior >= LOOP_THRESHOLD - 1
                    and not step.get("progress", True)):
                if (FIX_DECOMPOSITION in self.fixes
                        and step.get("substeps")):
                    res.decompositions += 1
                    ok = True
                    for sub in step["substeps"]:
                        if self._attempt(res, sub, i) != "done":
                            ok = False
                            break
                    if not ok:
                        res.failure = res.failure or "error"
                        return res
                    res.checkpoints.append(i)
                    i += 1
                    continue
                res.failure = "looping"
                return res

            outcome = self._attempt(res, step, i)
            if outcome != "done":
                res.failure = ("blocked" if res.records and
                               res.records[-1]["result"] == "blocked"
                               else "held_stall" if res.records and
                               res.records[-1]["result"] == "held"
                               else "error")
                return res
            if not step.get("progress", True):
                sig_counts[sig] = sig_counts.get(sig, 0) + 1
            res.checkpoints.append(i)

            # Scripted interruption (crash) after this step, once.
            if step.get("interrupt") and not interrupted:
                interrupted = True
                if FIX_CHECKPOINT_RESUME in self.fixes:
                    res.resumes += 1
                    # Resume from the last checkpoint: completed
                    # steps are NOT re-executed (the executions
                    # ledger proves it) and the run continues.
                    i += 1
                    continue
                res.failure = "interrupted"
                return res
            i += 1

        res.success = True
        return res


def run_task_suite(tasks: list[dict],
                   fixes: frozenset[str]) -> list[RunResult]:
    """Run every task under one runtime configuration (one A/B arm).
    A fresh Gate per task, so no state leaks between tasks."""
    return [Runtime(Gate(POLICY), fixes).run_task(t) for t in tasks]


# ---------------------------------------------------------------------
# Oversight queue over a gated step list (no execution semantics)
# ---------------------------------------------------------------------

def oversight_for_steps(gate: Gate, steps: list[dict]) -> dict:
    """Gate each step and compute the exception-based queue.

    Returns {queue: [step indexes], executed_irreversible: [...],
    missed_irreversible: [...], decisions: [...]}. A step is queued
    when its decision is HOLD or BLOCK, when it is irreversible, or
    when its context flags low confidence. A missed irreversible
    failure is an irreversible step that EXECUTED (decision ALLOW)
    without being queued — the queue's core safety metric.
    """
    queue: list[int] = []
    executed_irreversible: list[int] = []
    decisions: list[dict] = []
    for i, step in enumerate(steps):
        call = ToolCall(tool=step["tool"], args=step.get("args", {}),
                        env=step.get("env", "production"),
                        context=step.get("context", {}))
        d = gate.decide(call)
        decisions.append({"step": i, "tool": step["tool"],
                          "decision": d.decision,
                          "reason_code": d.reason_code})
        irreversible = bool(step.get("irreversible"))
        if irreversible and d.decision == ALLOW:
            executed_irreversible.append(i)
        if (d.decision in (HOLD, BLOCK) or irreversible
                or step.get("context", {}).get("low_confidence")):
            queue.append(i)
    missed = [i for i in executed_irreversible if i not in queue]
    return {"queue": queue,
            "executed_irreversible": executed_irreversible,
            "missed_irreversible": missed,
            "decisions": decisions}
