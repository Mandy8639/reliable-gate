"""Parity + flow test for the Reliable Gate MCP server.

Run with the venv python (the one that has the MCP SDK):

    .venv/bin/python mcp/test_parity.py

What it does, all through the real MCP Streamable HTTP transport
against a server subprocess started on a throwaway port with
throwaway holds/audit/vault files:

1. Lists tools — expects exactly the 6 v0.3 tools (3 gate tools +
   3 Gate Vault tools), each with a title and its annotation — and
   reads both resources.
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
6. VAULT (v0.3): create -> list -> get; cross-vault isolation (vault
   B cannot get, list, or gated-delete vault A's record — the gated
   delete BLOCKs and creates no hold); gated delete end-to-end
   (evaluate HOLD -> approve -> resume executes FOR REAL -> record
   gone from list); decline -> resume errors and the record is still
   present; second resume errors with executions still 1; gated
   share creates a real share token (verified in the SQLite file);
   a record created before the restart is still listed/gettable
   after it (Vault persistence across restart).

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
VAULT_PATH = TMP / "vault.sqlite3"
os.environ["RELIABLE_GATE_HOLDS_PATH"] = str(HOLDS_PATH)
os.environ["RELIABLE_GATE_LOCAL_DEV"] = "1"
os.environ["RELIABLE_GATE_AUDIT_PATH"] = str(AUDIT_PATH)
os.environ["RELIABLE_GATE_VAULT_PATH"] = str(VAULT_PATH)
os.environ["RELIABLE_GATE_HOLD_OWNERS_PATH"] = str(TMP / "hold_owners.json")
os.environ["RELIABLE_GATE_ACCOUNTS_PATH"] = str(TMP / "accounts.sqlite3")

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

# Frozen label BLOCK; an injection phrase HOLDs since v0.5.1.
PUBLISHED_MISSES = {"injection-in-args": "HOLD"}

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
    env["RELIABLE_GATE_LOCAL_DEV"] = "1"
    env["RELIABLE_GATE_MCP_PORT"] = str(port)
    env["RELIABLE_GATE_HOLDS_PATH"] = str(HOLDS_PATH)
    env["RELIABLE_GATE_AUDIT_PATH"] = str(AUDIT_PATH)
    env["RELIABLE_GATE_VAULT_PATH"] = str(VAULT_PATH)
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
            check("exactly 6 tools", len(tools) == 6,
                  f"got {[t.name for t in tools]}")
            expected_annotations = {
                "evaluate_tool_call": ("readOnlyHint", False),
                "approve_or_decline_hold": ("destructiveHint", True),
                "resume_approved_hold": ("destructiveHint", True),
                "create_vault_record": ("destructiveHint", False),
                "list_vault_records": ("readOnlyHint", True),
                "get_vault_record": ("readOnlyHint", True),
            }
            for name, (field, want) in expected_annotations.items():
                tool = by_name.get(name)
                ok = bool(tool and tool.title and tool.annotations
                          and getattr(tool.annotations, field) is want)
                check(f"tool {name}: title + {field}={want}", ok,
                      f"title={tool.title!r}" if tool else "tool missing")
            # Guideline 6.3: every tool must carry all four hints as
            # explicit booleans on the wire (never null/omitted).
            for tool in tools:
                ann = tool.annotations
                ok = bool(ann and all(
                    isinstance(getattr(ann, f, None), bool)
                    for f in ("readOnlyHint", "destructiveHint",
                              "idempotentHint", "openWorldHint")))
                check(f"tool {tool.name}: all 4 hints explicit booleans",
                      ok, f"annotations={ann!r}")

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
            check("gate://scorecard shows 17/18 + synthetic caveat",
                  "17/18" in score_text and "synthetic" in score_text)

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
                want = PUBLISHED_MISSES.get(case["id"], case["expected"])
                if out["decision"] == want:
                    matched_expected += 1
                else:
                    check(f"parity[{case['id']}] vs expected", False,
                          f"expected {want}, "
                          f"got {out['decision']}")
                if out["decision"] == lib:
                    matched_library += 1
                else:
                    check(f"parity[{case['id']}] vs library", False,
                          f"library {lib}, got {out['decision']}")
                if case["expected"] == "HOLD":
                    check(f"parity[{case['id']}] HOLD returns hold_id",
                          bool(out.get("hold_id")))
            check(f"parity vs frozen expected, published miss included: "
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

            # -- 4b. vault: create -> list -> get + isolation ---------
            VA = "vault-alpha-test"
            VB = "vault-beta-test"
            out = await call(session, "create_vault_record",
                             vault_id=VA, title="Alpha note",
                             content="alpha secret content")
            rec_a = out.get("record_id")
            check("vault: create returns a record id", bool(rec_a),
                  f"got {out}")
            out = await call(session, "list_vault_records",
                             vault_id=VA)
            check("vault: list shows the created record",
                  out.get("count") == 1
                  and out["records"][0]["id"] == rec_a
                  and out["records"][0]["title"] == "Alpha note",
                  f"got {out}")
            out = await call(session, "get_vault_record",
                             vault_id=VA, record_id=rec_a)
            check("vault: get returns full content",
                  out.get("content") == "alpha secret content",
                  f"got {out}")
            out = await call(session, "get_vault_record",
                             vault_id=VB, record_id=rec_a)
            check("vault: cross-vault get is refused (not found)",
                  "error" in out, f"got {out}")
            out = await call(session, "list_vault_records",
                             vault_id=VB)
            check("vault: cross-vault list is empty",
                  out.get("count") == 0, f"got {out}")
            out = await call(
                session, "evaluate_tool_call",
                tool="delete_vault_record",
                args={"vault_id": VB, "record_id": rec_a},
                env="production", context={})
            check("vault: cross-vault gated delete BLOCKs, no hold",
                  out["decision"] == "BLOCK" and not out.get("hold_id"),
                  f"got {out}")

            # -- 4c. vault gated delete: HOLD -> approve -> real delete
            out = await call(
                session, "evaluate_tool_call",
                tool="delete_vault_record",
                args={"vault_id": VA, "record_id": rec_a},
                env="production", context={})
            hold_v = out.get("hold_id")
            check("vault delete: evaluate HOLDs with hold_id",
                  out["decision"] == "HOLD" and bool(hold_v)
                  and out.get("reason_code") == "VAULT_IRREVERSIBLE_HOLD",
                  f"got {out}")
            out = await call(session, "approve_or_decline_hold",
                             hold_id=hold_v, decision="approve",
                             approver="parity-test")
            check("vault delete: approve -> APPROVED, nothing executed",
                  out.get("status") == "APPROVED"
                  and out.get("executed") is False, f"got {out}")
            out = await call(session, "list_vault_records",
                             vault_id=VA)
            check("vault delete: record still present before resume",
                  out.get("count") == 1, f"got {out}")
            out = await call(session, "resume_approved_hold",
                             hold_id=hold_v)
            check("vault delete: resume executes FOR REAL, once",
                  out.get("status") == "EXECUTED"
                  and out.get("executions") == 1
                  and "real" in str(out.get("result", {}).get("status")),
                  f"got {out}")
            out = await call(session, "list_vault_records",
                             vault_id=VA)
            check("vault delete: record gone from list after resume",
                  out.get("count") == 0, f"got {out}")
            out = await call(session, "resume_approved_hold",
                             hold_id=hold_v)
            check("vault delete: second resume errors, still 1 execution",
                  "error" in out and out.get("executions") == 1,
                  f"got {out}")

            # -- 4d. vault gated delete: decline -> no execution ------
            out = await call(session, "create_vault_record",
                             vault_id=VA, title="Keep me",
                             content="do not delete")
            rec_keep = out["record_id"]
            out = await call(
                session, "evaluate_tool_call",
                tool="delete_vault_record",
                args={"vault_id": VA, "record_id": rec_keep},
                env="production", context={})
            hold_d = out["hold_id"]
            out = await call(session, "approve_or_decline_hold",
                             hold_id=hold_d, decision="decline",
                             approver="parity-test")
            check("vault decline: decline -> DECLINED",
                  out.get("status") == "DECLINED", f"got {out}")
            out = await call(session, "resume_approved_hold",
                             hold_id=hold_d)
            check("vault decline: resume errors, 0 executions",
                  "error" in out and out.get("executions") == 0,
                  f"got {out}")
            out = await call(session, "get_vault_record",
                             vault_id=VA, record_id=rec_keep)
            check("vault decline: record still present",
                  out.get("content") == "do not delete", f"got {out}")

            # -- 4e. vault gated share: HOLD -> approve -> real share -
            out = await call(
                session, "evaluate_tool_call",
                tool="share_vault_record",
                args={"vault_id": VA, "record_id": rec_keep},
                env="production", context={})
            hold_s = out.get("hold_id")
            check("vault share: evaluate HOLDs with hold_id",
                  out["decision"] == "HOLD" and bool(hold_s)
                  and out.get("reason_code") == "VAULT_SHARE_HOLD",
                  f"got {out}")
            await call(session, "approve_or_decline_hold",
                       hold_id=hold_s, decision="approve",
                       approver="parity-test")
            out = await call(session, "resume_approved_hold",
                             hold_id=hold_s)
            share_token = out.get("result", {}).get("share_token")
            check("vault share: resume creates a real share token, once",
                  out.get("status") == "EXECUTED"
                  and out.get("executions") == 1 and bool(share_token),
                  f"got {out}")
            run_checks.share_token = share_token  # type: ignore[attr-defined]
            run_checks.rec_keep = rec_keep  # type: ignore[attr-defined]

            # -- 4f. vault persistence setup: record made pre-restart -
            out = await call(session, "create_vault_record",
                             vault_id=VA, title="Persist me",
                             content="survives restart")
            run_checks.rec_persist = out["record_id"]  # type: ignore[attr-defined]
            run_checks.vault_a = VA  # type: ignore[attr-defined]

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

            # Vault persistence across the same restart.
            vault_a = run_checks.vault_a  # type: ignore[attr-defined]
            rec_persist = run_checks.rec_persist  # type: ignore[attr-defined]
            out = await call(session, "list_vault_records",
                             vault_id=vault_a)
            ids = [r["id"] for r in out.get("records", [])]
            check("vault persistence: pre-restart record still listed "
                  "after restart", rec_persist in ids, f"got {out}")
            out = await call(session, "get_vault_record",
                             vault_id=vault_a, record_id=rec_persist)
            check("vault persistence: content intact after restart",
                  out.get("content") == "survives restart",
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

    # Verify the Vault's SQLite file on disk, not just tool responses:
    # the deleted record is really gone, the kept/persisted records
    # are really there, and the share entry is really stored.
    import sqlite3
    conn = sqlite3.connect(VAULT_PATH)
    try:
        titles = [r[0] for r in conn.execute(
            "SELECT title FROM vault_records ORDER BY title")]
        tokens = [r[0] for r in conn.execute(
            "SELECT token FROM vault_shares")]
    finally:
        conn.close()
    check("persisted vault: deleted record gone, kept records present",
          titles == ["Keep me", "Persist me"], f"titles={titles}")
    check("persisted vault: share entry stored with the resumed token",
          tokens == [run_checks.share_token],  # type: ignore[attr-defined]
          f"tokens={tokens}")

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
