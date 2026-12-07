"""Cedar-style policy surface for the Cortex Tools Pack.

IMPORTANT, stated plainly: this is a documented DSL subset
inspired by the Cedar policy language's surface shape. It is
NOT the real Cedar engine, NOT the real Cedar language, and it
makes no claim of compatibility with Amazon Verified Permissions
or any Cedar tooling. The subset exists so the pack's policies
can be read in a Cedar-like permit / forbid form and checked
mechanically for parity against the Python gate. Wherever this
surface is described (README, demo, scorecards), it is labelled
"Cedar-style DSL subset".

The subset, exactly as implemented here:

- A policy file is a list of statements, one per line. Blank
  lines and lines starting with // are ignored.
- A statement is:
    EFFECT ( principal, ACTION, resource ) when { CONDITIONS };
  The `when { ... }` clause is optional (an unconditional
  statement). EFFECT is one of: permit, hold, forbid.
  Real Cedar has no `hold` effect: `hold` is this subset's
  documented extension, mapping to the gate's HOLD decision.
- ACTION is `action == "tool_name"`, `action in ["tool_a",
  "tool_b"]`, or `action == "*"` (this subset's wildcard: any
  action, used for the deny-by-default and catalog-state rules
  that must also cover tool names nobody has registered yet).
- A line `@reason_code("CODE")` directly before a statement
  attaches the gate reason code that statement stands for. This
  annotation is part of this subset, not of real Cedar.
- CONDITIONS are joined by && (no ||, no parentheses, and no
  general negation operator in this subset). Each condition
  is one of:
    path == literal      path != literal
    path > number        path < number
    path >= number       path <= number
    "literal" in path        (membership in a list field)
    path in path             (membership: value of one field in
                              the list held by another field)
    path in ["a", "b"]       (membership in a literal list)
    "literal" not in path    (non-membership: the two membership
    path not in path          forms above also work with
                              `not in`)
  The subset has no regex operator, so the injection-pattern
  scan is a derived boolean input fact (context.injection_hit),
  computed by the parity runner from the core gate's pattern
  list; the Rego encoding, which does have regex, evaluates the
  patterns itself.
  A path is principal.<field>, context.<field>, or
  resource.<field>. A literal is a double-quoted string, an
  integer, true, false, or null. A missing field reads as null.
- Evaluation semantics (a documented deviation from real Cedar,
  which uses forbid-overrides combining): statements are tried
  in file order and the FIRST statement whose action matches and
  whose conditions all hold decides. permit maps to ALLOW, hold
  maps to HOLD, forbid maps to BLOCK. If no statement matches,
  the result is BLOCK with reason code DEFAULT_DENY
  (deny-by-default, like the gate).

The input document is a plain dict with keys principal (the
SIMULATED identity claims plus derived identity facts), action
(the tool name), resource (the catalog facts for the tool), and
context (env, region, now, target tenant). The Cortex parity
runner (evals/run_cortex_cedar_parity_eval.py) builds that
document from the same frozen cases the Python gate and the
Rego policy are graded on, so all three encodings are fed the
same facts.
"""
from __future__ import annotations

import re

_EFFECTS = {"permit": "ALLOW", "hold": "HOLD", "forbid": "BLOCK"}

_STATEMENT_RE = re.compile(
    r'^(permit|hold|forbid)\s*\(\s*principal\s*,\s*'
    r'(action\s*==\s*"[^"]+"|action\s+in\s*\[[^\]]*\])'
    r'\s*,\s*resource\s*\)'
    r'(?:\s*when\s*\{\s*(.*?)\s*\})?\s*;\s*$')

_REASON_RE = re.compile(r'^@reason_code\("([A-Z_]+)"\)\s*$')

_COND_IN_LITERAL_LIST = re.compile(r'^([\w.]+)\s+in\s*\[([^\]]*)\]$')
_COND_STRING_IN_PATH = re.compile(r'^"([^"]*)"\s+in\s+([\w.]+)$')
_COND_PATH_IN_PATH = re.compile(r'^([\w.]+)\s+in\s+([\w.]+)$')
_COND_STRING_NOT_IN_PATH = re.compile(r'^"([^"]*)"\s+not\s+in\s+([\w.]+)$')
_COND_PATH_NOT_IN_PATH = re.compile(r'^([\w.]+)\s+not\s+in\s+([\w.]+)$')
_COND_COMPARE = re.compile(
    r'^([\w.]+)\s*(==|!=|>=|<=|>|<)\s*(.+)$')


def _parse_literal(text: str):
    text = text.strip()
    if text.startswith('"') and text.endswith('"') and len(text) >= 2:
        return text[1:-1]
    if text == "true":
        return True
    if text == "false":
        return False
    if text == "null":
        return None
    return int(text)  # raises ValueError on anything else, by design


def _parse_string_list(text: str) -> list:
    return [item.strip()[1:-1] for item in text.split(",")
            if item.strip()]


def _resolve(doc: dict, path: str):
    parts = path.split(".")
    node = doc.get(parts[0])
    for part in parts[1:]:
        if not isinstance(node, dict):
            return None
        node = node.get(part)
    return node


def _eval_condition(cond: str, doc: dict) -> bool:
    cond = cond.strip()
    m = _COND_IN_LITERAL_LIST.match(cond)
    if m and not cond.startswith('"'):
        value = _resolve(doc, m.group(1))
        return value in _parse_string_list(m.group(2))
    m = _COND_STRING_NOT_IN_PATH.match(cond)
    if m:
        container = _resolve(doc, m.group(2))
        return not (isinstance(container, list) and m.group(1) in container)
    m = _COND_PATH_NOT_IN_PATH.match(cond)
    if m:
        value = _resolve(doc, m.group(1))
        container = _resolve(doc, m.group(2))
        return not (isinstance(container, list) and value in container)
    m = _COND_STRING_IN_PATH.match(cond)
    if m:
        container = _resolve(doc, m.group(2))
        return isinstance(container, list) and m.group(1) in container
    m = _COND_PATH_IN_PATH.match(cond)
    if m:
        value = _resolve(doc, m.group(1))
        container = _resolve(doc, m.group(2))
        return isinstance(container, list) and value in container
    m = _COND_COMPARE.match(cond)
    if m:
        left = _resolve(doc, m.group(1))
        op = m.group(2)
        right = _parse_literal(m.group(3))
        if op == "==":
            return left == right
        if op == "!=":
            return left != right
        if left is None or right is None:
            return False
        if op == ">":
            return left > right
        if op == "<":
            return left < right
        if op == ">=":
            return left >= right
        if op == "<=":
            return left <= right
    raise ValueError(f"unsupported condition in Cedar-style subset: {cond!r}")


def parse_policies(text: str) -> list[dict]:
    """Parse the DSL subset. Raises ValueError with the line
    number on any line the subset does not support: a policy the
    subset cannot express fails loudly, never silently."""
    statements = []
    pending_reason = None
    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("//"):
            continue
        m = _REASON_RE.match(line)
        if m:
            pending_reason = m.group(1)
            continue
        m = _STATEMENT_RE.match(line)
        if not m:
            raise ValueError(
                f"line {lineno}: not a statement in the Cedar-style "
                f"DSL subset: {line!r}")
        effect, action_expr, conditions = m.group(1), m.group(2), m.group(3)
        if action_expr.startswith("action =="):
            actions = [action_expr.split('"')[1]]
        else:
            actions = _parse_string_list(
                action_expr[action_expr.index("[") + 1:
                            action_expr.rindex("]")])
        conds = []
        if conditions:
            conds = [c.strip() for c in conditions.split("&&") if c.strip()]
            for cond in conds:
                _eval_condition_shape(cond)
        statements.append({
            "effect": effect, "actions": actions, "conditions": conds,
            "reason_code": pending_reason or (
                "ALLOW" if effect == "permit" else effect.upper()),
            "line": lineno})
        pending_reason = None
    return statements


def _eval_condition_shape(cond: str) -> None:
    """Validate a condition parses (against an empty document the
    comparison itself may be False, but a malformed condition
    raises instead of returning)."""
    probe = {"principal": {}, "context": {}, "resource": {}}
    _eval_condition(cond, probe)


def evaluate_policies(statements: list[dict], doc: dict) -> tuple[str, str]:
    """First matching statement decides (see module docstring for
    this subset's semantics). Returns (decision, reason_code)."""
    action = doc.get("action")
    for statement in statements:
        if "*" not in statement["actions"] \
                and action not in statement["actions"]:
            continue
        if all(_eval_condition(c, doc) for c in statement["conditions"]):
            return _EFFECTS[statement["effect"]], statement["reason_code"]
    return "BLOCK", "DEFAULT_DENY"


def evaluate_text(text: str, doc: dict) -> tuple[str, str]:
    return evaluate_policies(parse_policies(text), doc)
