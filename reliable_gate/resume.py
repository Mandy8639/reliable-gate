"""Resume-after-approval for Reliable Gate.

A HOLD decision pauses a call; it does not execute it. A human may
approve or decline it, and an approved hold may then be resumed —
at most once.

Design, from the durable-agent-workflows pattern (read, not copied:
that repo's code was not run, imported, or copied here — see README):
commit the outcome to durable storage *before* the next step runs,
and on resume reuse the stored outcome instead of re-running the
step. Here the "step" is the tool execution itself:

- HOLD is created and written to disk (state HELD) before anything
  executes.
- approve() only flips HELD -> APPROVED and persists that flip.
  It does not execute anything.
- resume() loads the stored state from disk (a fresh HoldStore on
  the same file is a crash/restart), executes only if the stored
  state is APPROVED, then flips APPROVED -> EXECUTED and persists
  that flip *before* returning. It first persists EXECUTING, so a
  crash mid-execution leaves a reloaded store refusing a second
  run — at-most-once in that window, the safe side for an
  irreversible call.
- decline() flips HELD -> DECLINED and persists it; a declined
  hold can never execute.
- A second approve, a second resume, or a resume of a declined /
  already-executed hold is an error and executes nothing.

At-most-once is therefore a property of the stored state, not of
in-memory bookkeeping: if the process dies between approve and
resume, the reloaded store still says APPROVED and resume executes
once; if it dies after execution, the reloaded store says EXECUTED
(or EXECUTING, if it died before the outcome was saved) and resume
refuses. Memory never runs ahead of disk: a transition that cannot be
saved is undone in memory and raised to the caller.

Every transition writes an audit record (via the caller's audit
path). The fake executor is the only thing that "runs" a call, and
it only runs calls resume() hands it — one APPROVED hold, once.
"""
from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass

from .audit import FakeToolExecutor
from .gate import HOLD, Decision, ToolCall


class HoldError(ValueError):
    """Raised when a hold transition is invalid. Nothing executes."""


def _hold_id(call: ToolCall, decision: Decision) -> str:
    canonical = json.dumps(
        {"tool": call.tool, "args": call.args, "env": call.env,
         "context": call.context, "decision": decision.decision,
         "reason_code": decision.reason_code},
        sort_keys=True)
    return hashlib.sha256(canonical.encode()).hexdigest()[:16]


@dataclass
class Hold:
    hold_id: str
    call: ToolCall
    decision: Decision
    status: str  # HELD | APPROVED | EXECUTED | DECLINED
    executions: int = 0
    result: dict | None = None

    def to_dict(self) -> dict:
        return {
            "hold_id": self.hold_id,
            "tool": self.call.tool,
            "args": self.call.args,
            "env": self.call.env,
            "context": self.call.context,
            "decision": self.decision.decision,
            "reason_code": self.decision.reason_code,
            "reason": self.decision.reason,
            "status": self.status,
            "executions": self.executions,
            "result": self.result,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Hold":
        call = ToolCall(tool=data["tool"], args=data["args"],
                        env=data["env"], context=data.get("context", {}))
        decision = Decision(decision=data["decision"],
                            reason_code=data["reason_code"],
                            reason=data["reason"],
                            tool=data["tool"], env=data["env"])
        return cls(hold_id=data["hold_id"], call=call, decision=decision,
                   status=data["status"],
                   executions=data.get("executions", 0),
                   result=data.get("result"))


class HoldStore:
    """Durable hold store backed by one JSON file, written atomically
    (temp file + os.replace) so a crash mid-write cannot corrupt it."""

    def __init__(self, path: str):
        self.path = path
        self._holds: dict[str, Hold] = {}
        if os.path.exists(path):
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
            for item in data.get("holds", []):
                hold = Hold.from_dict(item)
                self._holds[hold.hold_id] = hold

    def _persist(self) -> None:
        tmp = self.path + ".tmp"
        os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump({"holds": [h.to_dict() for h in self._holds.values()]},
                      f, sort_keys=True, indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.path)

    def _transition(self, hold: Hold, **changes) -> None:
        """Apply ``changes`` and save them, or change nothing."""
        before = {name: getattr(hold, name) for name in changes}
        for name, value in changes.items():
            setattr(hold, name, value)
        try:
            self._persist()
        except BaseException:
            for name, value in before.items():
                setattr(hold, name, value)
            raise

    def ids(self) -> list[str]:
        """Every stored hold id, oldest first."""
        return list(self._holds)

    def remove(self, hold_ids) -> None:
        """Drop finished holds from the store (the audit log keeps the
        evidence). A hold that could still execute is never removed."""
        gone = [self.get(h) for h in hold_ids]
        for hold in gone:
            if hold.status not in ("EXECUTED", "DECLINED"):
                raise HoldError(
                    f"Cannot remove a hold in state {hold.status}.")
        before = dict(self._holds)
        for hold in gone:
            self._holds.pop(hold.hold_id, None)
        try:
            self._persist()
        except BaseException:
            self._holds = before
            raise

    def create(self, call: ToolCall, decision: Decision) -> Hold:
        if decision.decision != HOLD:
            raise HoldError(
                f"Only a HOLD decision can be held; got {decision.decision}. "
                "BLOCK calls are never held, ALLOW calls run immediately.")
        hold_id = _hold_id(call, decision)
        if hold_id in self._holds:
            return self._holds[hold_id]
        hold = Hold(hold_id=hold_id, call=call, decision=decision,
                    status="HELD")
        self._holds[hold_id] = hold
        try:
            self._persist()
        except BaseException:
            del self._holds[hold_id]
            raise
        return hold

    def get(self, hold_id: str) -> Hold:
        try:
            return self._holds[hold_id]
        except KeyError:
            raise HoldError(f"Unknown hold id: {hold_id}") from None

    def approve(self, hold_id: str) -> Hold:
        hold = self.get(hold_id)
        if hold.status != "HELD":
            raise HoldError(
                f"Cannot approve a hold in state {hold.status}; "
                "only HELD can be approved. Nothing executed.")
        self._transition(hold, status="APPROVED")
        return hold

    def decline(self, hold_id: str) -> Hold:
        hold = self.get(hold_id)
        if hold.status != "HELD":
            raise HoldError(
                f"Cannot decline a hold in state {hold.status}; "
                "only HELD can be declined. Nothing executed.")
        self._transition(hold, status="DECLINED")
        return hold

    def resume(self, hold_id: str, executor: FakeToolExecutor) -> dict:
        """Execute an APPROVED hold at most once.

        Reloading is the caller's job: construct a fresh HoldStore on
        the same path (simulating a crash/restart) and call resume()
        on it. The stored status decides, not in-memory state.
        """
        hold = self.get(hold_id)
        if hold.status != "APPROVED":
            raise HoldError(
                f"Cannot resume a hold in state {hold.status}; "
                "only APPROVED can resume. Nothing executed.")
        # Mark EXECUTING and persist *before* executing, so a crash
        # mid-execution cannot cause a second execution on resume:
        # a reloaded store says EXECUTING, and resume() refuses it.
        # This makes the guarantee at-most-once, not exactly-once, in
        # the narrow crash-during-execution window — the safe side
        # for an irreversible call. A stuck EXECUTING hold needs
        # human review of the outside ledger, not an automatic retry.
        self._transition(hold, status="EXECUTING")
        # Execute through the fake executor, which itself refuses
        # anything that is not an ALLOW-shaped handoff; we hand it a
        # synthetic ALLOW decision for this exact approved call.
        result = executor.execute(
            hold.call,
            Decision(decision="ALLOW", reason_code="APPROVED_HOLD",
                     reason="Hold approved by a human; resuming once.",
                     tool=hold.call.tool, env=hold.call.env))
        # If this save fails the hold stays EXECUTING, in memory and on
        # disk: the effect happened, and it can never run again.
        self._transition(hold, executions=hold.executions + 1,
                         result=result, status="EXECUTED")
        return result
