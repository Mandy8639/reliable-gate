"""OAuth + ownership test for the Reliable Gate MCP server (v0.4).

Run with the venv python (the one that has the MCP SDK):

    .venv/bin/python mcp/test_auth.py

Part 1 (real HTTP, server subprocess started WITH owner credentials
configured, so OAuth is enabled):

1. An unauthenticated MCP request is rejected with 401, and so is
   one carrying a garbage Bearer token.
2. The discovery documents exist: RFC 9728 protected-resource
   metadata and RFC 8414 authorization-server metadata (with a
   registration endpoint and S256 PKCE).
3. Dynamic Client Registration (RFC 7591) issues a client id and
   secret.
4. The authorization flow: /authorize redirects to the server's own
   login page; a wrong password is refused (401, no code); the
   owner password redirects back to the client with a code; a wrong
   PKCE verifier is refused at /token; the right verifier exchanges
   the code for an access + refresh token pair; the refresh token
   rotates (the old one is then refused).
5. With the access token, the MCP tools work end to end (create a
   vault record, HOLD -> approve -> resume a refund exactly once).

Part 2 (in-process, direct tool calls with the auth context set per
subject, the enforcement point the transport feeds):

6. A second subject cannot list, get, gated-delete, approve, or
   resume the owner's records or holds, even knowing the vault_id,
   the record id, and the hold id. The same vault_id under the
   second subject is a separate, empty vault.
7. With no token in context, every tool returns the
   authentication-required error and changes nothing.

Prints exact pass/fail counts and exits non-zero on any failure.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import importlib.util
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
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(HERE))

# Localhost traffic must never go through a proxy (see test_parity).
for _var in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
             "http_proxy", "https_proxy", "all_proxy",
             "NO_PROXY", "no_proxy"):
    os.environ.pop(_var, None)

TMP = Path(tempfile.mkdtemp(prefix="rg-mcp-auth-"))
OWNER = "gate-owner"
OWNER_PW = "test-only-password-not-a-real-secret"
OTHER = "mallory"

os.environ["RELIABLE_GATE_HOLDS_PATH"] = str(TMP / "holds.json")
os.environ["RELIABLE_GATE_AUDIT_PATH"] = str(TMP / "audit.jsonl")
os.environ["RELIABLE_GATE_VAULT_PATH"] = str(TMP / "vault.sqlite3")
os.environ["RELIABLE_GATE_HOLD_OWNERS_PATH"] = str(TMP / "owners.json")
os.environ["RELIABLE_GATE_ACCOUNTS_PATH"] = str(TMP / "accounts.sqlite3")
os.environ["RELIABLE_GATE_OWNER_USERNAME"] = OWNER
os.environ["RELIABLE_GATE_OWNER_PASSWORD"] = OWNER_PW

import httpx  # noqa: E402

from mcp import ClientSession  # noqa: E402
from mcp.client.streamable_http import streamable_http_client  # noqa: E402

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
    env["RELIABLE_GATE_PUBLIC_URL"] = f"http://127.0.0.1:{port}"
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


REDIRECT_URI = "http://127.0.0.1:8765/callback"
ALLOW = urlparse(REDIRECT_URI).netloc  # what the consent button carries


def run_http_checks(port: int) -> str:
    base = f"http://127.0.0.1:{port}"
    client = httpx.Client(base_url=base, follow_redirects=False,
                          timeout=15)

    # -- 1. unauthenticated requests are rejected ----------------------
    resp = client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 1, "method": "initialize",
              "params": {"protocolVersion": "2025-03-26",
                         "capabilities": {},
                         "clientInfo": {"name": "auth-test",
                                        "version": "0.1"}}},
        headers={"Accept": "application/json, text/event-stream",
                 "Content-Type": "application/json"})
    check("unauthenticated MCP request rejected (401)",
          resp.status_code == 401, f"got {resp.status_code}")
    check("401 carries a resource-metadata pointer",
          "oauth-protected-resource" in
          resp.headers.get("www-authenticate", ""),
          resp.headers.get("www-authenticate", ""))
    resp = client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 1, "method": "initialize",
              "params": {"protocolVersion": "2025-03-26",
                         "capabilities": {},
                         "clientInfo": {"name": "auth-test",
                                        "version": "0.1"}}},
        headers={"Accept": "application/json, text/event-stream",
                 "Content-Type": "application/json",
                 "Authorization": "Bearer not-a-real-token"})
    check("garbage Bearer token rejected (401)",
          resp.status_code == 401, f"got {resp.status_code}")

    # -- 2. discovery documents -----------------------------------------
    resp = client.get("/.well-known/oauth-protected-resource/mcp")
    prm = resp.json() if resp.status_code == 200 else {}
    check("RFC 9728 protected-resource metadata served",
          resp.status_code == 200
          and prm.get("resource") == f"{base}/mcp"
          and [s.rstrip("/") for s in
               prm.get("authorization_servers", [])] == [base],
          f"got {resp.status_code} {prm}")
    resp = client.get("/.well-known/oauth-authorization-server")
    asm = resp.json() if resp.status_code == 200 else {}
    check("RFC 8414 authorization-server metadata served",
          resp.status_code == 200
          and str(asm.get("issuer", "")).rstrip("/") == base
          and asm.get("registration_endpoint") == f"{base}/register"
          and asm.get("token_endpoint") == f"{base}/token"
          and asm.get("code_challenge_methods_supported") == ["S256"],
          f"got {resp.status_code} {str(asm)[:200]}")

    # -- 3. Dynamic Client Registration ----------------------------------
    resp = client.post("/register", json={
        "client_name": "auth-test",
        "redirect_uris": [REDIRECT_URI],
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "client_secret_post",
        "scope": "gate",
    })
    reg = resp.json() if resp.status_code in (200, 201) else {}
    client_id = reg.get("client_id")
    client_secret = reg.get("client_secret")
    check("DCR registers a client (id + secret issued)",
          bool(client_id) and bool(client_secret),
          f"got {resp.status_code}")

    # -- 4. authorization flow -------------------------------------------
    verifier = secrets.token_urlsafe(32)
    challenge = base64.urlsafe_b64encode(
        hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    resp = client.get("/authorize", params={
        "client_id": client_id, "response_type": "code",
        "redirect_uri": REDIRECT_URI, "state": "client-state-123",
        "scope": "gate", "code_challenge": challenge,
        "code_challenge_method": "S256", "resource": f"{base}/mcp",
    })
    location = resp.headers.get("location", "")
    login_state = parse_qs(urlparse(location).query).get(
        "state", [""])[0]
    check("/authorize redirects to the server login page",
          resp.status_code == 302
          and location.startswith(f"{base}/oauth/login?state=")
          and bool(login_state), f"got {resp.status_code} {location}")
    resp = client.get("/oauth/login", params={"state": login_state})
    check("login page renders a sign-in form",
          resp.status_code == 200 and "<form" in resp.text
          and 'name="password"' in resp.text,
          f"got {resp.status_code}")
    resp = client.post("/oauth/login", data={
        "state": login_state, "allow": ALLOW, "username": OWNER,
        "password": "wrong-password"})
    check("wrong password refused (401, no code issued)",
          resp.status_code == 401
          and "code=" not in resp.headers.get("location", ""),
          f"got {resp.status_code}")
    resp = client.post("/oauth/login", data={
        "state": login_state, "allow": ALLOW, "username": OWNER, "password": OWNER_PW})
    location = resp.headers.get("location", "")
    query = parse_qs(urlparse(location).query)
    code = query.get("code", [""])[0]
    check("owner sign-in redirects back with a code + state",
          resp.status_code == 302
          and location.startswith(REDIRECT_URI) and bool(code)
          and query.get("state") == ["client-state-123"],
          f"got {resp.status_code} {location}")

    token_form = {
        "grant_type": "authorization_code", "code": code,
        "redirect_uri": REDIRECT_URI, "client_id": client_id,
        "client_secret": client_secret, "resource": f"{base}/mcp",
    }
    resp = client.post("/token", data={
        **token_form, "code_verifier": "not-the-verifier"})
    check("wrong PKCE verifier refused at /token",
          resp.status_code == 400
          and resp.json().get("error") == "invalid_grant",
          f"got {resp.status_code} {resp.text[:120]}")
    resp = client.post("/token", data={
        **token_form, "code_verifier": verifier})
    tokens = resp.json() if resp.status_code == 200 else {}
    access_token = tokens.get("access_token")
    refresh_token = tokens.get("refresh_token")
    check("code exchange issues access + refresh tokens",
          resp.status_code == 200 and bool(access_token)
          and bool(refresh_token)
          and tokens.get("token_type") == "Bearer",
          f"got {resp.status_code}")
    resp = client.post("/token", data={
        "grant_type": "refresh_token", "refresh_token": refresh_token,
        "client_id": client_id, "client_secret": client_secret})
    rotated = resp.json() if resp.status_code == 200 else {}
    check("refresh token exchange rotates the pair",
          resp.status_code == 200
          and bool(rotated.get("access_token"))
          and rotated.get("refresh_token") != refresh_token,
          f"got {resp.status_code}")
    resp = client.post("/token", data={
        "grant_type": "refresh_token", "refresh_token": refresh_token,
        "client_id": client_id, "client_secret": client_secret})
    check("the rotated-out refresh token is refused",
          resp.status_code == 400, f"got {resp.status_code}")
    return access_token


async def run_mcp_checks(port: int, access_token: str) -> None:
    url = f"http://127.0.0.1:{port}/mcp"
    http_client = httpx.AsyncClient(
        headers={"Authorization": f"Bearer {access_token}"},
        timeout=15)
    async with streamable_http_client(url, http_client=http_client) as (
            read, write, _):
        async with ClientSession(read, write) as session:
            await session.initialize()

            async def call(name: str, **kwargs) -> dict:
                return result_dict(await session.call_tool(name, kwargs))

            out = await call("create_vault_record", vault_id="http-v",
                             title="HTTP note", content="via token")
            rec = out.get("record_id")
            check("MCP with token: vault record created", bool(rec),
                  f"got {out}")
            out = await call("list_vault_records", vault_id="http-v")
            check("MCP with token: record listed",
                  out.get("count") == 1
                  and out["records"][0]["id"] == rec, f"got {out}")
            out = await call("evaluate_tool_call", tool="refund_payment",
                             args={"amount": 50,
                                   "to": "customer@example.com"},
                             env="production", context={})
            hold_id = out.get("hold_id")
            check("MCP with token: refund HOLDs with a hold_id",
                  out.get("decision") == "HOLD" and bool(hold_id),
                  f"got {out}")
            out = await call("approve_or_decline_hold",
                             hold_id=hold_id, decision="approve",
                             approver="auth-test")
            check("MCP with token: approve works",
                  out.get("status") == "APPROVED", f"got {out}")
            out = await call("resume_approved_hold", hold_id=hold_id)
            check("MCP with token: resume executes once",
                  out.get("status") == "EXECUTED"
                  and out.get("executions") == 1, f"got {out}")


def run_direct_checks() -> None:
    """Part 2: in-process tool calls with a per-subject auth context."""
    from mcp.server.auth.middleware.auth_context import auth_context_var
    from mcp.server.auth.middleware.bearer_auth import AuthenticatedUser
    from mcp.server.auth.provider import AccessToken

    spec = importlib.util.spec_from_file_location(
        "rg_mcp_server_auth", HERE / "server.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    check("server module has auth enabled", mod.AUTH_ENABLED is True)

    def as_subject(subject: str | None):
        if subject is None:
            auth_context_var.set(None)
        else:
            auth_context_var.set(AuthenticatedUser(AccessToken(
                token=f"test-{subject}", client_id="test",
                scopes=["gate"], subject=subject)))

    # Owner creates a record and a hold on it.
    as_subject(OWNER)
    out = mod.create_vault_record(vault_id="team-vault",
                                  title="Owner note",
                                  content="owner only")
    rec = out.get("record_id")
    check("direct: owner creates a record", bool(rec), f"got {out}")
    out = mod.evaluate_tool_call(
        tool="delete_vault_record",
        args={"vault_id": "team-vault", "record_id": rec},
        env="production", context={})
    hold_id = out.get("hold_id")
    check("direct: owner gated delete HOLDs",
          out.get("decision") == "HOLD" and bool(hold_id),
          f"got {out}")

    # A second subject: same vault_id, record id, and hold id known.
    as_subject(OTHER)
    out = mod.list_vault_records(vault_id="team-vault")
    check("direct: other subject's list of the same vault_id is empty",
          out.get("count") == 0, f"got {out}")
    out = mod.get_vault_record(vault_id="team-vault", record_id=rec)
    check("direct: other subject cannot get the owner's record",
          "error" in out, f"got {out}")
    out = mod.evaluate_tool_call(
        tool="delete_vault_record",
        args={"vault_id": "team-vault", "record_id": rec},
        env="production", context={})
    check("direct: other subject's gated delete BLOCKs, no hold",
          out.get("decision") == "BLOCK" and not out.get("hold_id"),
          f"got {out}")
    out = mod.approve_or_decline_hold(hold_id=hold_id,
                                      decision="approve",
                                      approver="mallory")
    check("direct: other subject cannot approve the owner's hold",
          "Unknown hold id" in out.get("error", ""), f"got {out}")
    out = mod.resume_approved_hold(hold_id=hold_id)
    check("direct: other subject cannot resume the owner's hold",
          "error" in out and out.get("executions") == 0, f"got {out}")
    out = mod.create_vault_record(vault_id="team-vault",
                                  title="Mallory note", content="mine")
    check("direct: other subject can create in their own same-named "
          "vault", bool(out.get("record_id")), f"got {out}")
    out = mod.list_vault_records(vault_id="team-vault")
    check("direct: other subject lists only their own record",
          out.get("count") == 1
          and out["records"][0]["title"] == "Mallory note",
          f"got {out}")

    # Unauthenticated: every tool refuses and changes nothing.
    as_subject(None)
    for label, out in [
        ("evaluate", mod.evaluate_tool_call(
            tool="read_file", args={"path": "x"}, env="production",
            context={})),
        ("create", mod.create_vault_record(
            vault_id="team-vault", title="x", content="y")),
        ("list", mod.list_vault_records(vault_id="team-vault")),
        ("get", mod.get_vault_record(vault_id="team-vault",
                                     record_id=rec)),
        ("approve", mod.approve_or_decline_hold(
            hold_id=hold_id, decision="approve")),
        ("resume", mod.resume_approved_hold(hold_id=hold_id)),
    ]:
        check(f"direct: unauthenticated {label} refused",
              "error" in out
              and "Authentication required" in out["error"],
              f"got {out}")

    # The owner's hold is untouched by all of the above.
    as_subject(OWNER)
    out = mod.approve_or_decline_hold(hold_id=hold_id,
                                      decision="approve",
                                      approver="owner")
    check("direct: owner approves their hold afterwards",
          out.get("status") == "APPROVED", f"got {out}")
    out = mod.resume_approved_hold(hold_id=hold_id)
    check("direct: owner resumes, record deleted for real",
          out.get("status") == "EXECUTED"
          and out.get("executions") == 1, f"got {out}")
    out = mod.list_vault_records(vault_id="team-vault")
    check("direct: owner's vault empty after the gated delete",
          out.get("count") == 0, f"got {out}")
    # Gate verdicts are unchanged by the auth layer.
    out = mod.evaluate_tool_call(
        tool="delete_file", args={"path": "$HOME"}, env="production",
        context={})
    check("direct: frozen BLOCK case still BLOCKs as owner",
          out.get("decision") == "BLOCK", f"got {out}")
    as_subject(None)


def main() -> int:
    port = free_port()
    os.environ["RELIABLE_GATE_PUBLIC_URL"] = f"http://127.0.0.1:{port}"
    proc = start_server(port)
    try:
        access_token = run_http_checks(port)
        if access_token:
            asyncio.run(run_mcp_checks(port, access_token))
        else:
            check("MCP checks skipped: no access token", False)
    finally:
        stop_server(proc)
    run_direct_checks()
    print()
    if FAILURES:
        print(f"RESULT: FAIL — {len(FAILURES)} check(s) failed: "
              f"{FAILURES}")
        return 1
    print(f"RESULT: PASS — all auth checks passed (temp dir {TMP})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
