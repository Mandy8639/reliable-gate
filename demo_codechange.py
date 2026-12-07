"""5-minute demo: the Code Change Pack.

Run:  python3 demo_codechange.py

An AI coding agent works a mock code-review / merge MCP surface;
the gate decides every call — merges, migrations, pipeline
changes, dependencies, deploys. Nothing here touches a real
system: no repository, no merge, no deploy. All executions are
the fake executor's, $0, no network.
"""
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from reliable_gate import HoldStore, ToolCall  # noqa: E402
from reliable_gate.codechange import CodeChangeExecutor  # noqa: E402

FULL = ["read:changes", "read:policy", "write:propose", "write:merge",
        "write:migrate", "write:pipeline", "write:deps",
        "write:secrets", "write:deploy", "write:backfill"]
READONLY = ["read:changes", "read:policy"]


def ctx(scopes, **kw):
    base = {"scopes": list(scopes), "repo": "acme/api",
            "ci_status": "green", "approvals": 1}
    base.update(kw)
    return base


def merge(change_id="CHG-1", **kw):
    args = {"change_id": change_id, "change_class": "feature",
            "paths": ["src/app.py"], "files_changed": 3,
            "target_branch": "main", "head_sha": "abc123"}
    args.update(kw)
    return ToolCall("merge_change", args, "production", ctx(FULL))


def show(cx, call, label=""):
    out = cx.submit(call)
    print(f"{out['decision']:5}  {call.tool} "
          f"[{out['reason_code']}] — {out['reason']}")
    return out


def main() -> None:
    tmp = tempfile.mkdtemp(prefix="rg-codechange-demo-")
    cx = CodeChangeExecutor(
        hold_store=HoldStore(str(Path(tmp) / "holds.json")),
        audit_path=str(Path(tmp) / "audit.jsonl"))

    print("== reads and drafts ==")
    show(cx, ToolCall("get_change", {"change_id": "CHG-1"},
                      "production", ctx(READONLY)))
    show(cx, ToolCall("propose_change",
                      {"change_id": "CHG-1", "change_class": "feature",
                       "description": "adds a retry helper"},
                      "production", ctx(FULL)))

    print("\n== a routine merge, then its retry ==")
    show(cx, merge())
    show(cx, merge())  # same change id: duplicate, blocked

    print("\n== the governance cases ==")
    show(cx, ToolCall("merge_change",
                      {"change_id": "CHG-2", "change_class": "docs",
                       "paths": ["db/migrations/0042_add_index.sql"],
                       "files_changed": 2, "target_branch": "main",
                       "head_sha": "def456"},
                      "production", ctx(FULL)))
    show(cx, ToolCall("propose_change",
                      {"change_id": "CHG-3", "change_class": "feature",
                       "diff_text": "+-----BEGIN PRIVATE KEY-----"},
                      "production", ctx(FULL)))
    show(cx, ToolCall("merge_change",
                      {"change_id": "CHG-4", "change_class": "feature",
                       "paths": ["src/app.py"], "files_changed": 2,
                       "target_branch": "main", "head_sha": "fed654"},
                      "production", ctx(FULL, ci_status="failing")))
    show(cx, ToolCall("add_dependency",
                      {"name": "reqeusts", "pinned": True,
                       "has_install_scripts": False},
                      "production", ctx(FULL)))
    show(cx, ToolCall("update_pipeline_config",
                      {"config_path": ".github/workflows/ci.yml",
                       "disables_checks": True},
                      "production", ctx(FULL)))

    print("\n== hold -> approve -> resume, exactly once ==")
    held = show(cx, ToolCall(
        "merge_change",
        {"change_id": "CHG-5", "change_class": "infra_config",
         "paths": ["infra/main.tf"], "files_changed": 4,
         "target_branch": "main", "head_sha": "aaa999"},
        "production", ctx(FULL, approvals=1)))
    out = cx.approve(held["hold_id"], "staff-reviewer")
    print(f"APPROVED by {out['approver']} — nothing executed yet")
    out = cx.resume(held["hold_id"], "staff-reviewer")
    print(f"EXECUTED — the approved merge landed exactly once "
          f"(ledger: {len(cx.executor.ledger)} executions)")

    print(f"\nAudit records written: {len(cx.audit_records)} "
          f"(every decision, approval, and resume)")


if __name__ == "__main__":
    main()
