"""Multi-user accounts test for the Reliable Gate MCP server (v0.5).

Run with the venv python (the one that has the MCP SDK):

    .venv/bin/python mcp/test_multiuser.py

Real HTTP against a server subprocess with an owner AND a reviewer
account configured, sign-up open, and every data file in a temp dir:

1. A public client (token_endpoint_auth_method "none", how ChatGPT
   and Claude register) can register, sign up, and get tokens.
2. Sign-up and sign-in pages refuse to work outside a live
   authorization request; sign-up rejects mismatched passwords,
   bad usernames, a missing Terms box, and taken usernames.
3. The seeded reviewer signs in and sees sample data in the
   'review-demo' vault.
4. Two users evaluating the identical call get separate holds, each
   approvable by its own owner only; re-running a call that already
   executed creates a fresh hold instead of returning the old one.
5. Restart persistence: after a server restart, the registered client,
   the access token and the refresh token all still work.
6. Rate limiting: repeated bad passwords for one username get 429.
7. Quotas: oversize record content is refused.
8. Account deletion: wrong password and server-managed accounts are
   refused; a real deletion removes the user's records, kills their
   tokens, and their sign-in stops working.
9. The request log has client IPs and paths but never query strings
   or token values.

Prints exact pass/fail counts and exits non-zero on any failure.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import secrets
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import parse_qs, urlparse

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent

for _var in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
             "http_proxy", "https_proxy", "all_proxy",
             "NO_PROXY", "no_proxy"):
    os.environ.pop(_var, None)

import httpx  # noqa: E402

from mcp import ClientSession  # noqa: E402
from mcp.client.streamable_http import streamable_http_client  # noqa: E402

TMP = Path(tempfile.mkdtemp(prefix="rg-mcp-multiuser-"))
OWNER, OWNER_PW = "gate-owner", "test-only-owner-password"
REVIEWER, REVIEWER_PW = "reviewer", "test-only-reviewer-password"
REDIRECT_URI = "http://127.0.0.1:8766/callback"
ALLOW = "127.0.0.1:8766"  # the value the consent button carries
FAILURES: list[str] = []
PASSES = 0


def check(label: str, ok: bool, detail: str = "") -> None:
    global PASSES
    print(f"[{'PASS' if ok else 'FAIL'}] {label}"
          + (f" — {detail}" if detail and not ok else ""))
    if ok:
        PASSES += 1
    else:
        FAILURES.append(label)


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


LOG = TMP / "server.log"


def start_server(port: int) -> subprocess.Popen:
    env = dict(os.environ)
    env.update({
        "RELIABLE_GATE_MCP_HOST": "127.0.0.1",
        "RELIABLE_GATE_MCP_PORT": str(port),
        "RELIABLE_GATE_PUBLIC_URL": f"http://127.0.0.1:{port}",
        "RELIABLE_GATE_HOLDS_PATH": str(TMP / "holds.json"),
        "RELIABLE_GATE_AUDIT_PATH": str(TMP / "audit.jsonl"),
        "RELIABLE_GATE_VAULT_PATH": str(TMP / "vault.sqlite3"),
        "RELIABLE_GATE_HOLD_OWNERS_PATH": str(TMP / "owners.json"),
        "RELIABLE_GATE_ACCOUNTS_PATH": str(TMP / "accounts.sqlite3"),
        "RELIABLE_GATE_OWNER_USERNAME": OWNER,
        "RELIABLE_GATE_OWNER_PASSWORD": OWNER_PW,
        "RELIABLE_GATE_REVIEWER_USERNAME": REVIEWER,
        "RELIABLE_GATE_REVIEWER_PASSWORD": REVIEWER_PW,
        "PYTHONPATH": str(ROOT),
    })
    log = open(LOG, "ab")
    proc = subprocess.Popen([sys.executable, str(HERE / "server.py")],
                            env=env, stdout=log, stderr=log)
    deadline = time.time() + 30
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"server exited early, see {LOG}")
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


def register_public_client(http: httpx.Client) -> str:
    resp = http.post("/register", json={
        "client_name": "multiuser-test", "redirect_uris": [REDIRECT_URI],
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"], "token_endpoint_auth_method": "none",
        "scope": "gate"})
    reg = resp.json() if resp.status_code in (200, 201) else {}
    check("public client (auth method none) registers",
          bool(reg.get("client_id")) and not reg.get("client_secret"),
          f"got {resp.status_code} {resp.text[:200]}")
    return reg.get("client_id", "")


def start_authorize(http: httpx.Client, base: str, client_id: str):
    verifier = secrets.token_urlsafe(32)
    challenge = base64.urlsafe_b64encode(
        hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    resp = http.get("/authorize", params={
        "client_id": client_id, "response_type": "code",
        "redirect_uri": REDIRECT_URI, "state": "cs", "scope": "gate",
        "code_challenge": challenge, "code_challenge_method": "S256",
        "resource": f"{base}/mcp"})
    location = resp.headers.get("location", "")
    state = parse_qs(urlparse(location).query).get("state", [""])[0]
    return state, verifier


def exchange(http: httpx.Client, base: str, client_id: str,
             redirect: str, verifier: str) -> dict:
    code = parse_qs(urlparse(redirect).query).get("code", [""])[0]
    resp = http.post("/token", data={
        "grant_type": "authorization_code", "code": code,
        "redirect_uri": REDIRECT_URI, "client_id": client_id,
        "code_verifier": verifier, "resource": f"{base}/mcp"})
    return resp.json() if resp.status_code == 200 else {}


def sign_in(http, base, client_id, username, password) -> dict:
    state, verifier = start_authorize(http, base, client_id)
    resp = http.post("/oauth/login", data={
        "state": state, "allow": ALLOW, "username": username, "password": password})
    if resp.status_code != 302:
        return {}
    return exchange(http, base, client_id, resp.headers["location"],
                    verifier)


def sign_up(http, base, client_id, username, password) -> dict:
    state, verifier = start_authorize(http, base, client_id)
    resp = http.post("/oauth/signup", data={
        "state": state, "allow": ALLOW, "username": username, "password": password,
        "confirm": password, "accept": "yes"})
    if resp.status_code != 302:
        return {"_status": resp.status_code, "_body": resp.text}
    return exchange(http, base, client_id, resp.headers["location"],
                    verifier)


def result_dict(result) -> dict:
    if getattr(result, "structuredContent", None):
        return dict(result.structuredContent)
    for item in result.content:
        text = getattr(item, "text", None)
        if text:
            return json.loads(text)
    raise RuntimeError(f"no parseable tool result: {result!r}")


async def tool_calls(port: int, token: str, calls: list) -> list[dict]:
    """Run [(tool, kwargs), ...] in one MCP session."""
    out: list[dict] = []
    http_client = httpx.AsyncClient(
        headers={"Authorization": f"Bearer {token}"}, timeout=15)
    async with streamable_http_client(
            f"http://127.0.0.1:{port}/mcp", http_client=http_client) as (
            read, write, _):
        async with ClientSession(read, write) as session:
            await session.initialize()
            for name, kwargs in calls:
                out.append(result_dict(
                    await session.call_tool(name, kwargs)))
    return out


def run_tools(port: int, token: str, calls: list) -> list[dict]:
    return asyncio.run(tool_calls(port, token, calls))


def mcp_status(base: str, token: str) -> int:
    resp = httpx.post(f"{base}/mcp", json={
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2025-03-26", "capabilities": {},
                   "clientInfo": {"name": "t", "version": "0"}}},
        headers={"Accept": "application/json, text/event-stream",
                 "Authorization": f"Bearer {token}"}, timeout=15)
    return resp.status_code


REFUND = {"tool": "refund_payment",
          "args": {"amount": 125, "to": "test-customer@example.com"},
          "env": "production", "context": {}}


def main() -> int:
    port = free_port()
    base = f"http://127.0.0.1:{port}"
    proc = start_server(port)
    alice: dict = {}
    try:
        http = httpx.Client(base_url=base, follow_redirects=False,
                            timeout=30)
        client_id = register_public_client(http)

        # -- 2. pages need a live authorization request -----------------
        resp = http.get("/oauth/signup", params={"state": "made-up"})
        check("sign-up page refuses a made-up state (400)",
              resp.status_code == 400, f"got {resp.status_code}")
        resp = http.get("/oauth/login", params={"state": "made-up"})
        check("sign-in page refuses a made-up state (400)",
              resp.status_code == 400, f"got {resp.status_code}")
        state, _ = start_authorize(http, base, client_id)
        resp = http.get("/oauth/login", params={"state": state})
        check("sign-in page links to sign-up",
              resp.status_code == 200 and "/oauth/signup?state=" in resp.text,
              f"got {resp.status_code}")
        for label, form in (
                ("mismatched passwords", {"username": "alice",
                                          "password": "long-enough-1",
                                          "confirm": "different-1",
                                          "accept": "yes"}),
                ("a bad username", {"username": "a!",
                                    "password": "long-enough-1",
                                    "confirm": "long-enough-1",
                                    "accept": "yes"}),
                ("a missing Terms box", {"username": "alice",
                                         "password": "long-enough-1",
                                         "confirm": "long-enough-1"}),
                ("a short password", {"username": "alice",
                                      "password": "short",
                                      "confirm": "short",
                                      "accept": "yes"})):
            resp = http.post("/oauth/signup", data={"state": state, "allow": ALLOW, **form})
            check(f"sign-up rejects {label} (400)",
                  resp.status_code == 400, f"got {resp.status_code}")

        # -- 1. sign-up with a public client -----------------------------
        alice = sign_up(http, base, client_id, "alice", "alice-password-1")
        check("alice signs up and gets tokens",
              bool(alice.get("access_token"))
              and bool(alice.get("refresh_token")), f"got {alice}")
        bob = sign_up(http, base, client_id, "bob", "bob-password-12")
        check("bob signs up and gets tokens", bool(bob.get("access_token")),
              f"got {bob}")
        dup = sign_up(http, base, client_id, "ALICE", "another-password")
        check("a taken username (case-insensitive) is refused",
              dup.get("_status") == 400 and "taken" in dup.get("_body", ""),
              f"got {dup.get('_status')}")
        dup = sign_up(http, base, client_id, OWNER, "another-password")
        check("the owner's username cannot be signed up",
              dup.get("_status") == 400, f"got {dup.get('_status')}")

        # -- 3. reviewer sample data --------------------------------------
        reviewer = sign_in(http, base, client_id, REVIEWER, REVIEWER_PW)
        check("seeded reviewer signs in", bool(reviewer.get("access_token")),
              f"got {reviewer}")
        out = run_tools(port, reviewer["access_token"], [
            ("list_vault_records", {"vault_id": "review-demo"})])
        check("reviewer has 3 sample records in review-demo",
              out[0].get("count") == 3, f"got {out}")
        owner = sign_in(http, base, client_id, OWNER, OWNER_PW)
        check("owner still signs in with the environment password",
              bool(owner.get("access_token")), f"got {owner}")

        # -- 4. identical calls, separate holds ---------------------------
        a = run_tools(port, alice["access_token"], [
            ("evaluate_tool_call", REFUND),
            ("create_vault_record", {"vault_id": "v", "title": "alice note",
                                     "content": "private"}),
        ])
        b = run_tools(port, bob["access_token"], [
            ("evaluate_tool_call", REFUND)])
        hold_a, hold_b = a[0].get("hold_id"), b[0].get("hold_id")
        check("identical refund from two users -> two different holds",
              bool(hold_a) and bool(hold_b) and hold_a != hold_b,
              f"a={hold_a} b={hold_b}")
        out = run_tools(port, bob["access_token"], [
            ("approve_or_decline_hold", {"hold_id": hold_a,
                                          "decision": "approve"}),
            ("list_vault_records", {"vault_id": "v"})])
        check("bob cannot approve alice's hold, or learn it exists",
              "Unknown hold id" in out[0].get("error", "")
              and out[0].get("status") == "UNKNOWN",
              f"got {out[0]}")
        check("bob's same-named vault is empty", out[1].get("count") == 0,
              f"got {out[1]}")
        out = run_tools(port, alice["access_token"], [
            ("evaluate_tool_call", REFUND),
            ("approve_or_decline_hold", {"hold_id": hold_a,
                                          "decision": "approve"}),
            ("resume_approved_hold", {"hold_id": hold_a}),
            ("evaluate_tool_call", REFUND),
        ])
        check("re-evaluating a pending call returns the same hold",
              out[0].get("hold_id") == hold_a, f"got {out[0]}")
        check("alice approves and resumes her hold exactly once",
              out[2].get("status") == "EXECUTED"
              and out[2].get("executions") == 1, f"got {out[2]}")
        check("re-running an executed call creates a fresh HELD hold",
              out[3].get("hold_id") not in (None, hold_a)
              and out[3].get("hold_status") == "HELD", f"got {out[3]}")

        # -- 7. quotas ------------------------------------------------------
        out = run_tools(port, alice["access_token"], [
            ("create_vault_record", {"vault_id": "v", "title": "big",
                                     "content": "x" * 20_001})])
        check("oversize record content is refused",
              "too long" in out[0].get("error", ""), f"got {out}")

        # -- 6. login rate limiting -----------------------------------------
        statuses = []
        for _ in range(11):
            state, _ = start_authorize(http, base, client_id)
            statuses.append(http.post("/oauth/login", data={
                "state": state, "allow": ALLOW, "username": "bob",
                "password": "wrong-password"}).status_code)
        check("10 bad passwords -> 401s, then 429",
              statuses[:10] == [401] * 10 and statuses[10] == 429,
              f"got {statuses}")

        # -- 5a. token audience --------------------------------------------
        from accounts import AccountStore
        store, later = AccountStore(str(TMP / "accounts.sqlite3")), int(
            time.time()) + 3600
        me = store.load_access(alice["access_token"])["subject"]
        for name, resource in (("right-aud", f"{base}/mcp"),
                               ("wrong-aud", "https://other.example/mcp")):
            store.save_grant(
                access=name, refresh=name + "-r", client_id=client_id,
                subject=me, scopes=["gate"], resource=resource,
                access_expires=later, refresh_expires=later)
        check("a token issued for this server is accepted",
              mcp_status(base, "right-aud") == 200)
        check("a token issued for another server is refused",
              mcp_status(base, "wrong-aud") == 401)

        # -- 5. restart persistence ----------------------------------------
        stop_server(proc)
        proc = start_server(port)
        check("after restart: alice's access token still works",
              mcp_status(base, alice["access_token"]) == 200,
              "initialize did not return 200")
        resp = http.post("/token", data={
            "grant_type": "refresh_token",
            "refresh_token": alice["refresh_token"],
            "client_id": client_id})
        check("after restart: refresh token still works (client kept)",
              resp.status_code == 200
              and bool(resp.json().get("access_token")),
              f"got {resp.status_code} {resp.text[:200]}")
        alice_access = (resp.json().get("access_token")
                        if resp.status_code == 200 else "")
        out = run_tools(port, alice_access, [
            ("list_vault_records", {"vault_id": "v"})])
        check("after restart: alice's records are still hers",
              out[0].get("count") == 1, f"got {out}")

        # -- 8. account deletion -------------------------------------------
        resp = http.post("/account/delete", data={
            "username": "alice", "password": "wrong-password-x",
            "confirm": "DELETE"})
        check("deletion with a wrong password is refused (401)",
              resp.status_code == 401, f"got {resp.status_code}")
        resp = http.post("/account/delete", data={
            "username": REVIEWER, "password": REVIEWER_PW,
            "confirm": "DELETE"})
        check("the reviewer account cannot be deleted (403)",
              resp.status_code == 403, f"got {resp.status_code}")
        resp = http.post("/account/delete", data={
            "username": "alice", "password": "alice-password-1",
            "confirm": "delete"})
        check("deletion needs the exact word DELETE (400)",
              resp.status_code == 400, f"got {resp.status_code}")
        resp = http.post("/account/delete", data={
            "username": "alice", "password": "alice-password-1",
            "confirm": "DELETE"})
        check("alice deletes her account",
              resp.status_code == 200 and "1 vault records" in resp.text,
              f"got {resp.status_code} {resp.text[:300]}")
        check("alice's token stops working (401)",
              mcp_status(base, alice_access) == 401)
        check("alice can no longer sign in",
              not sign_in(http, base, client_id, "alice",
                          "alice-password-1"))
        again = sign_up(http, base, client_id, "alice", "new-alice-pass-1")
        check("a new 'alice' can sign up", bool(again.get("access_token")),
              f"got {again}")
        out = run_tools(port, again["access_token"], [
            ("list_vault_records", {"vault_id": "v"})])
        check("the new alice sees none of the old alice's records",
              out[0].get("count") == 0, f"got {out}")
    finally:
        stop_server(proc)

    # -- 9. request log hygiene --------------------------------------------
    log = LOG.read_text(errors="replace")
    lines = [ln for ln in log.splitlines() if ln.startswith("request ")]
    check("request log has one line per request with ip and ua",
          len(lines) > 20 and all(" ip=" in ln and ' ua="' in ln
                                  for ln in lines), f"{len(lines)} lines")
    leaked = [t for t in (alice.get("access_token"),
                          alice.get("refresh_token")) if t and t in log]
    check("request log never contains a token", not leaked)
    check("request log never contains a query string",
          not any("?" in ln.split(" ")[2] for ln in lines))
    check("health checks are not logged",
          not any(" /healthz " in ln for ln in lines))

    total = PASSES + len(FAILURES)
    print(f"\n{PASSES}/{total} checks passed")
    if FAILURES:
        print("RESULT: FAIL — " + "; ".join(FAILURES))
        return 1
    print(f"RESULT: PASS — all multi-user checks passed (temp dir {TMP})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
