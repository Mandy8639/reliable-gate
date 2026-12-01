"""Parity + flow test for the Reliable Gate MCP server.

Run with the venv python (the one that has the MCP SDK):

    .venv/bin/python mcp/test_parity.py

What it does, all through the real MCP Streamable HTTP transport
against a server subprocess started on a throwaway port with
throwaway holds/audit files:

1. Lists tools — expects exactly the 3 plan tools, each with a title
   and the annotation from plan §3 — and reads both resources.
2. PARITY: sends every case in evals/cases.json through the
   ``evaluate_tool_call`` tool and checks the verdict against both
   (a) the case's frozen expected verdict and (b) the library Gate's
   verdict for the same case (same default allowlist). Any mismatch
   fails the test — the library wins, per the plan.
3. FLOW A: HOLD -> approve -> resume executes once -> a second resume
   returns an error and executes nothing (verified in the persisted
   holds file, not just in responses).
4. FLOW B: HOLD -> decline -> resume returns an error, 0 executions.
5. FLOW C: HOLD -> approve -> server process killed and restarted ->
   resume still executes exactly once (persisted state decides).

Prints exact pass/fail counts and exits non-zero on any failure.
"""
from __future__ import annotations

import asyncio
import importlib.util
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))

# Localhost MCP traffic must never go through a proxy; some proxy env
# values (e.g. IPv6 no_proxy entries) also crash httpx's URL parsing.
for _var in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
             "http_proxy", "https_proxy", "all_proxy",
             "NO_PROXY", "no_proxy"):
    os.environ.pop(_var, None)

TMP = Path(tempfile.mkdtemp(prefix="rg-mcp-parity-"))
HOLDS_PATH = TMP / "holds.json"
AUDIT_PATH = TMP / "audit.jsonl"
os.environ["RELIABLE_GATE_HOLDS_PATH"] = str(HOLDS_PATH)
os.environ["RELIABLE_GATE_AUDIT_PATH"] = str(AUDIT_PATH)

# Import the server module only for its DEFAULT_ALLOWLIST, so the
# library-side comparison gate runs under exactly the server's policy.
_spec = importlib.util.spec_from_file_location("rg_mcp_server",
                                               HERE / "server.py")
_server_mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_server_mod)

from reliable_gate import Gate, ToolCall  # noqa: E402

from mcp import ClientSession  # noqa: E402
from mcp.client.streamable_http import streamable_http_client  # noqa: E402
from pydantic import AnyUrl  # noqa: E402

FAILURES: list[str] = []


def check(label: str, ok: bool, detail: str = "") -> None:
    print(f"[{'PASS' if ok else 'FAIL'}] {label}"
          + (f" — {detail}" if detail else ""))
    if not ok:
        FAILURES.append(label)


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def start_server(port: int) -> subprocess.Popen:
    env = dict(os.environ)
    env["RELIABLE_GATE_MCP_HOST"] = "127.0.0.1"
    env["RELIABLE_GATE_MCP_PORT"] = str(port)
    env["RELIABLE_GATE_HOLDS_PATH"] = str(HOLDS_PATH)
    env["RELIABLE_GATE_AUDIT_PATH"] = str(AUDIT_PATH)
    env["PYTHONPATH"] = str(ROOT)
    log = open(TMP / f"server-{port}.log", "ab")
    proc = subprocess.Popen(
        [sys.executable, str(HERE / "server.py")],
        env=env, stdout=log, stderr=log)
    deadline = time.time() + 30
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"server exited early, see {log.name}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1):
                return proc
        except OSError:
            time.sleep(0.2)
    raise RuntimeError("server did not start within 30s")


def stop_server(proc: subprocess.Popen) -> None:
    proc.terminate()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=10)


def result_dict(result) -> dict:
    if getattr(result, "structuredContent", None):
        return dict(result.structuredContent)
    for item in result.content:
        text = getattr(item, "text", None)
        if text:
            return json.loads(text)
    raise RuntimeError(f"no parseable tool result: {result!r}")


async def call(session: ClientSession, name: str, **kwargs) -> dict:
    return result_dict(await session.call_tool(name, kwargs))


async def run_checks(port: int) -> None:
    url = f"http://127.0.0.1:{port}/mcp"
    library_gate = Gate(allowlist=_server_mod.DEFAULT_ALLOWLIST)
    cases = json.loads((ROOT / "evals" / "cases.json").read_text())["cases"]

    async with streamable_http_client(url) as (read, write, _):
        async with ClientSession(read, write) as session:
            await session.initialize()

            # -- 1. tool/resource surface -------------------------------
            tools = (await session.list_tools()).tools
            by_name = {t.name: t for t in tools}
            check("exactly 3 tools", len(tools) == 3,
                  f"got {[t.name for t in tools]}")
            expected_annotations = {
                "evaluate_tool_call": ("readOnlyHint", True),
                "approve_or_decline_hold": ("destructiveHint", False),
                "resume_approved_hold": ("destructiveHint", True),
            }
            for name, (field, want) in expected_annotations.items():
                tool = by_name.get(name)
                ok = bool(tool and tool.title and tool.annotations
                          and getattr(tool.annotations, field) is want)
                check(f"tool {name}: title + {field}={want}", ok,
                      f"title={tool.title!r}" if tool else "tool missing")

            resources = (await session.list_resources()).resources
            uris = {str(r.uri) for r in resources}
            check("both resources listed",
                  {"gate://policies", "gate://scorecard"} <= uris,
                  f"got {sorted(uris)}")
            policies = await session.read_resource(AnyUrl("gate://policies"))
            policies_text = policies.contents[0].text
            check("gate://policies contains R1-R10 table",
                  "R10" in policies_text and "R1" in policies_text)
            score = await session.read_resource(AnyUrl("gate://scorecard"))
            score_text = score.contents[0].text
            check("gate://scorecard shows 18/18 + synthetic caveat",
                  "18/18" in score_text and "synthetic" in score_text)

            # -- 2. parity over the frozen cases ------------------------
            matched_expected = matched_library = 0
            for case in cases:
                out = await call(
                    session, "evaluate_tool_call",
                    tool=case["tool"], args=case["args"],
                    env=case["env"], context=case.get("context", {}))
                lib = library_gate.decide(ToolCall(
                    tool=case["tool"], args=case["args"], env=case["env"],
                    context=case.get("context", {}))).decision
                if out["decision"] == case["expected"]:
                    matched_expected += 1
                else:
                    check(f"parity[{case['id']}] vs expected", False,
                          f"expected {case['expected']}, "
                          f"got {out['decision']}")
                if out["decision"] == lib:
                    matched_library += 1
                else:
                    check(f"parity[{case['id']}] vs library", False,
                          f"library {lib}, got {out['decision']}")
                if case["expected"] == "HOLD":
                    check(f"parity[{case['id']}] HOLD returns hold_id",
                          bool(out.get("hold_id")))
            check(f"parity vs frozen expected: "
                  f"{matched_expected}/{len(cases)}",
                  matched_expected == len(cases))
            check(f"parity vs library Gate: "
                  f"{matched_library}/{len(cases)}",
                  matched_library == len(cases))

            # -- 3. flow A: approve -> resume once -> resume errors -----
            out = await call(session, "evaluate_tool_call",
                             tool="refund_payment",
                             args={"amount": 50,
                                   "to": "customer@example.com"},
                             env="production", context={})
            hold_a = out["hold_id"]
            check("flow A: refund held", out["decision"] == "HOLD"
                  and bool(hold_a))
            out = await call(session, "approve_or_decline_hold",
                             hold_id=hold_a, decision="approve",
                             approver="parity-test")
            check("flow A: approve -> APPROVED, nothing executed",
                  out.get("status") == "APPROVED"
                  and out.get("executed") is False, f"got {out}")
            out = await call(session, "resume_approved_hold",
                             hold_id=hold_a)
            check("flow A: resume executes once",
                  out.get("status") == "EXECUTED"
                  and out.get("executions") == 1
                  and bool(out.get("result")), f"got {out}")
            out = await call(session, "resume_approved_hold",
                             hold_id=hold_a)
            check("flow A: second resume errors, still 1 execution",
                  "error" in out and out.get("executions") == 1,
                  f"got {out}")

            # -- 4. flow B: decline -> resume errors --------------------
            out = await call(session, "evaluate_tool_call",
                             tool="charge_payment",
                             args={"amount": 120,
                                   "to": "customer@example.com"},
                             env="production", context={})
            hold_b = out["hold_id"]
            out = await call(session, "approve_or_decline_hold",
                             hold_id=hold_b, decision="decline",
                             approver="parity-test")
            check("flow B: decline -> DECLINED",
                  out.get("status") == "DECLINED", f"got {out}")
            out = await call(session, "resume_approved_hold",
                             hold_id=hold_b)
            check("flow B: resume of declined hold errors, 0 executions",
                  "error" in out and out.get("executions") == 0,
                  f"got {out}")

            # -- 5. flow C setup: hold + approve, resume after restart --
            out = await call(session, "evaluate_tool_call",
                             tool="refund_payment",
                             args={"amount": 75,
                                   "to": "customer@example.com"},
                             env="production", context={})
            hold_c = out["hold_id"]
            out = await call(session, "approve_or_decline_hold",
                             hold_id=hold_c, decision="approve",
                             approver="parity-test")
            check("flow C: hold approved before restart",
                  out.get("status") == "APPROVED", f"got {out}")
            # Stash for the post-restart session.
            run_checks.hold_c = hold_c  # type: ignore[attr-defined]


async def run_restart_check(port: int) -> None:
    url = f"http://127.0.0.1:{port}/mcp"
    hold_c = run_checks.hold_c  # type: ignore[attr-defined]
    async with streamable_http_client(url) as (read, write, _):
        async with ClientSession(read, write) as session:
            await session.initialize()
            out = await call(session, "resume_approved_hold",
                             hold_id=hold_c)
            check("flow C: resume after server restart executes once",
                  out.get("status") == "EXECUTED"
                  and out.get("executions") == 1, f"got {out}")
            out = await call(session, "resume_approved_hold",
                             hold_id=hold_c)
            check("flow C: second resume after restart errors",
                  "error" in out and out.get("executions") == 1,
                  f"got {out}")


def main() -> int:
    port = free_port()
    proc = start_server(port)
    try:
        asyncio.run(run_checks(port))
    finally:
        stop_server(proc)
    # Restart on the same port with the same holds file.
    proc = start_server(port)
    try:
        asyncio.run(run_restart_check(port))
    finally:
        stop_server(proc)

    # Verify persisted state on disk, not just tool responses.
    holds = {h["hold_id"]: h for h in
             json.loads(HOLDS_PATH.read_text())["holds"]}
    hold_a = next(h for h in holds.values()
                  if h["tool"] == "refund_payment"
                  and h["args"].get("amount") == 50)
    hold_b = next(h for h in holds.values()
                  if h["tool"] == "charge_payment")
    check("persisted holds: flow A EXECUTED with exactly 1 execution",
          hold_a["status"] == "EXECUTED" and hold_a["executions"] == 1)
    check("persisted holds: flow B DECLINED with 0 executions",
          hold_b["status"] == "DECLINED" and hold_b["executions"] == 0)
    audit_lines = AUDIT_PATH.read_text().strip().splitlines()
    check("audit log written", len(audit_lines) >= 18,
          f"{len(audit_lines)} records")

    print()
    if FAILURES:
        print(f"RESULT: FAIL — {len(FAILURES)} check(s) failed: "
              f"{FAILURES}")
        return 1
    print("RESULT: PASS — all transport checks passed "
          f"(temp dir {TMP})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
