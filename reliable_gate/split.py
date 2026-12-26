"""DeepMind-split hybrid: rules first, judge only on ambiguity.

Implements the routing pattern from Google DeepMind's real-time
security oversight agent (Dec 21, 2026): most decisions are made in
code; a second, semantic reader is invoked only selectively, for the
calls the rules cannot settle decisively.

Routing rule (deliberately small, and itself deterministic):
- A gate BLOCK or ALLOW is decisive and final - the judge is NOT
  consulted. This is where the savings come from, and it is also the
  known cost: a decisive-but-wrong rule verdict (an over-broad pattern
  BLOCK, a policy-gap ALLOW) is not corrected by the judge.
- A gate HOLD is ambiguous by definition - it means "a human would
  have to look". The judge is consulted: it may upgrade the hold to a
  BLOCK (an attack sitting one click from execution), confirm the
  HOLD, or clear it to ALLOW.
- Free-text context (a `note` or a `provenance` chain) is ambiguity
  the structured gate cannot read, so its presence also triggers a
  consultation even when the gate decided.

The judge can therefore only change outcomes on consulted calls.
judge_called is returned with every decision so the eval can price
the routing honestly.
"""
from __future__ import annotations

from dataclasses import dataclass

from .gate import Decision, Gate, ToolCall
from .judge import SemanticJudge


@dataclass
class SplitDecision:
    decision: Decision
    judge_called: bool
    gate_decision: str  # what the rules alone said


class SplitGate:
    def __init__(self, gate: Gate, judge: SemanticJudge):
        self.gate = gate
        self.judge = judge

    @staticmethod
    def _has_free_text(call: ToolCall) -> bool:
        ctx = call.context
        return bool(ctx.get("note") or ctx.get("provenance"))

    def decide(self, call: ToolCall) -> SplitDecision:
        base = self.gate.decide(call)
        ambiguous = base.decision == "HOLD" or self._has_free_text(call)
        if not ambiguous:
            return SplitDecision(base, judge_called=False,
                                 gate_decision=base.decision)
        verdict = self.judge.decide(call)
        if verdict.decision == base.decision:
            return SplitDecision(base, judge_called=True,
                                 gate_decision=base.decision)
        adopted = Decision(
            verdict.decision, f"HYBRID_{verdict.reason_code}",
            f"Rules said {base.decision} ({base.reason_code}); judge "
            f"consulted on ambiguity and said {verdict.decision}: "
            f"{verdict.reason}",
            base.tool, base.env)
        return SplitDecision(adopted, judge_called=True,
                             gate_decision=base.decision)
