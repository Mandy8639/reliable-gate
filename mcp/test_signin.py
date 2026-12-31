"""Sign-in hardening (v0.5.1), over the real ASGI app, temp files only.
Run: python mcp/test_signin.py"""
import base64
import hashlib
import json
import os
import secrets
import sqlite3
import sys
import tempfile
import time
import unittest
from pathlib import Path
from urllib.parse import parse_qs, urlparse

HERE = Path(__file__).resolve().parent
TMP = Path(tempfile.mkdtemp(prefix="rg-signin-"))
ACCOUNTS = TMP / "accounts.sqlite3"
BASE = "http://127.0.0.1:8765"
for k, v in {"HOLDS": "h.json", "AUDIT": "a.jsonl", "VAULT": "v.db",
             "HOLD_OWNERS": "o.json", "ACCOUNTS": ACCOUNTS.name}.items():
    os.environ[f"RELIABLE_GATE_{k}_PATH"] = str(TMP / v)
os.environ.update(RELIABLE_GATE_MCP_HOST="127.0.0.1",
                  RELIABLE_GATE_PUBLIC_URL=BASE,
                  RELIABLE_GATE_OWNER_USERNAME="owner",
                  RELIABLE_GATE_OWNER_PASSWORD="test-only-owner-pw",
                  RELIABLE_GATE_REVIEWER_USERNAME="reviewer",
                  RELIABLE_GATE_REVIEWER_PASSWORD="test-only-reviewer-pw")
sys.path.insert(0, str(HERE))


def sha(x):
    return hashlib.sha256(x.encode()).hexdigest()


# A database exactly as v0.5.0 (the live release) lays it out, with one
# app that uses a client secret and one that does not, both signed in
# as the reviewer. The server below starts on it.
OLD_SECRET = "OLD-CLIENT-SECRET-CANARY-0123456789"
LATER = int(time.time()) + 86_400


def make_v050_database():
    db = sqlite3.connect(ACCOUNTS)
    db.executescript("""
CREATE TABLE users (subject TEXT PRIMARY KEY,
 username TEXT NOT NULL UNIQUE COLLATE NOCASE, password_hash TEXT NOT NULL,
 kind TEXT NOT NULL DEFAULT 'user', created_at REAL NOT NULL);
CREATE TABLE oauth_clients (client_id TEXT PRIMARY KEY,
 info_json TEXT NOT NULL, created_at REAL NOT NULL);
CREATE TABLE access_tokens (token_hash TEXT PRIMARY KEY,
 client_id TEXT NOT NULL, subject TEXT, scopes TEXT NOT NULL,
 resource TEXT, expires_at INTEGER, refresh_hash TEXT);
CREATE TABLE refresh_tokens (token_hash TEXT PRIMARY KEY,
 client_id TEXT NOT NULL, subject TEXT, scopes TEXT NOT NULL,
 resource TEXT, expires_at INTEGER, access_hash TEXT);""")
    db.execute("INSERT INTO users VALUES ('rv_reviewer', 'reviewer', 'x',"
               " 'reviewer', 0)")
    for cid, method, secret in (("old-secret", "client_secret_post",
                                 OLD_SECRET), ("old-public", "none", None)):
        db.execute("INSERT INTO oauth_clients VALUES (?, ?, 0)", (
            cid, json.dumps({
                "client_id": cid, "client_secret": secret,
                "redirect_uris": ["https://chatgpt.com/cb"],
                "token_endpoint_auth_method": method,
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"], "scope": "gate"})))
        a, r = sha(cid + "-access"), sha(cid + "-refresh")
        tail = (cid, "rv_reviewer", '["gate"]', BASE + "/mcp", LATER)
        db.execute("INSERT INTO access_tokens VALUES (?,?,?,?,?,?,?)",
                   (a, *tail, r))
        db.execute("INSERT INTO refresh_tokens VALUES (?,?,?,?,?,?,?)",
                   (r, *tail, a))
    db.commit()
    db.close()


make_v050_database()
assert OLD_SECRET.encode() in ACCOUNTS.read_bytes()
import accounts  # noqa: E402
import server as S  # noqa: E402
from starlette.testclient import TestClient  # noqa: E402

http = TestClient(S.build_app(), base_url=BASE, follow_redirects=False)


def register(redirect="https://good.example/cb", method="none", **extra):
    return http.post("/register", json={
        "client_name": "Test app", "redirect_uris": [redirect],
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"], "token_endpoint_auth_method": method,
        "scope": "gate", **extra})


def authorize(cid, redirect="https://good.example/cb"):
    verifier = secrets.token_urlsafe(32)
    resp = http.get("/authorize", params={
        "client_id": cid, "response_type": "code",
        "redirect_uri": redirect, "state": "s", "scope": "gate",
        "code_challenge": base64.urlsafe_b64encode(hashlib.sha256(
            verifier.encode()).digest()).decode().rstrip("="),
        "code_challenge_method": "S256"})
    query = parse_qs(urlparse(resp.headers["location"]).query)
    return query["state"][0], verifier


def login(state, **form):
    return http.post("/oauth/login", data={
        "state": state, "username": "owner",
        "password": "test-only-owner-pw", **form})


def token(headers=None, **form):
    return http.post("/token", data=form, headers=headers)


def refresh(tok, cid, **form):
    return token(grant_type="refresh_token", refresh_token=tok,
                 client_id=cid, **form)


def live(access):
    return S._accounts.load_access(access) is not None


def connect(method="none", **auth):
    reg = register(method=method).json()
    state, verifier = authorize(reg["client_id"])
    back = login(state, allow="good.example").headers["location"]
    code = parse_qs(urlparse(back).query)["code"][0]
    form = dict(grant_type="authorization_code", code=code,
                redirect_uri="https://good.example/cb",
                client_id=reg["client_id"], code_verifier=verifier)
    return reg, form


class SignIn(unittest.TestCase):
    def setUp(self):
        for lim in (S._register_ip_limit, S._login_ip_limit,
                    S._login_user_limit, S._signup_ip_limit):
            lim._hits.clear()

    # -- consent ----------------------------------------------------------
    def test_attacker_app_is_named_and_gets_nothing_without_consent(self):
        evil = "https://chatgpt.com@evil.example/cb"
        cid = register(evil, client_name="<b>ChatGPT</b>").json()["client_id"]
        state, _ = authorize(cid, evil)
        for path in ("login", "signup"):
            page = http.get(f"/oauth/{path}", params={"state": state})
            self.assertIn("<strong>evil.example</strong>", page.text)
            self.assertIn("&lt;b&gt;ChatGPT", page.text)
            self.assertNotIn("<b>ChatGPT", page.text)
        for form in ({}, {"allow": ""}, {"allow": "chatgpt.com"}):
            resp = login(state, **form)
            self.assertEqual(resp.status_code, 400)
            self.assertNotIn("location", resp.headers)
        resp = http.post("/oauth/signup", data={
            "state": state, "username": "victim", "accept": "yes",
            "password": "victim-pass-1", "confirm": "victim-pass-1"})
        self.assertEqual(resp.status_code, 400)
        self.assertIsNone(S._accounts.authenticate("victim",
                                                   "victim-pass-1"))

    def test_app_name_cannot_hide_or_reorder_text(self):
        cid = register(client_name="Good\u202e\u200b\n app").json()[
            "client_id"]
        state, _ = authorize(cid)
        self.assertIn("<strong>Good app</strong>", http.get(
            "/oauth/login", params={"state": state}).text)

    def test_pressing_the_button_signs_in(self):
        cid = register().json()["client_id"]
        state, _ = authorize(cid)
        page = http.get("/oauth/login", params={"state": state}).text
        self.assertIn('name="allow" value="good.example"', page)
        self.assertEqual(login(state, allow="good.example").status_code, 302)

    def test_app_link_shows_its_scheme(self):
        cid = register("cursor://oauth/cb").json()["client_id"]
        state, _ = authorize(cid, "cursor://oauth/cb")
        self.assertIn("<strong>cursor://</strong>", http.get(
            "/oauth/login", params={"state": state}).text)

    def test_pages_cannot_be_framed(self):
        for path in ("/oauth/login", "/oauth/signup", "/account/delete"):
            h = http.get(path).headers
            self.assertEqual(h["x-frame-options"], "DENY", path)
            self.assertIn("frame-ancestors 'none'",
                          h["content-security-policy"])
            self.assertNotIn("form-action", h["content-security-policy"])

    # -- client secrets ----------------------------------------------------
    def test_client_secret_is_hashed_and_still_checked(self):
        for method in ("client_secret_post", "client_secret_basic"):
            reg, form = connect(method)
            cid, secret = reg["client_id"], reg["client_secret"]
            self.assertNotIn(secret.encode(), ACCOUNTS.read_bytes())
            stored = json.loads(S._accounts.load_client(cid))
            stored = stored["client_secret"]

            def send(value):
                if method == "client_secret_post":
                    return token(**form, client_secret=value)
                pair = base64.b64encode(f"{cid}:{value}".encode()).decode()
                return token({"Authorization": f"Basic {pair}"}, **form)
            for wrong in ("wrong", stored, stored[7:]):
                self.assertEqual(send(wrong).status_code, 401, method)
            self.assertEqual(token(**form).status_code, 401)
            self.assertEqual(send(secret).status_code, 200, method)

    # -- refresh replay ----------------------------------------------------
    def test_replayed_refresh_token_ends_the_sign_in(self):
        reg, form = connect()
        cid = reg["client_id"]
        _, other_form = connect()
        first = token(**form).json()
        other = token(**other_form).json()
        second = refresh(first["refresh_token"], cid).json()
        # A quick retry is refused but does not sign anyone out.
        self.assertEqual(refresh(first["refresh_token"], cid)
                         .status_code, 400)
        self.assertTrue(live(second["access_token"]))
        S._accounts._conn.execute(
            "UPDATE used_refresh_tokens SET used_at = used_at - 61")
        self.assertEqual(refresh(first["refresh_token"], cid)
                         .status_code, 400)
        self.assertFalse(live(first["access_token"]))
        self.assertFalse(live(second["access_token"]))
        self.assertEqual(refresh(second["refresh_token"], cid)
                         .status_code, 400)
        self.assertTrue(live(other["access_token"]))

    # -- registration ------------------------------------------------------
    def test_registration_flood_is_limited(self):
        codes = [register().status_code for _ in range(61)]
        self.assertEqual(codes, [201] * 60 + [429])

    def test_oversized_registration_is_refused(self):
        self.assertEqual(register(client_name="x" * 20_000).status_code, 400)

    def test_only_never_used_clients_expire(self):
        reg, form = connect()
        token(**form)
        unused = register().json()["client_id"]
        now = time.time()
        S._accounts.purge_unused_clients(now + 89 * 86_400)
        self.assertIsNotNone(S._accounts.load_client(unused))
        S._accounts.purge_unused_clients(now + 91 * 86_400)
        self.assertIsNone(S._accounts.load_client(unused))
        for kept in (reg["client_id"], "old-secret", "old-public"):
            self.assertIsNotNone(S._accounts.load_client(kept), kept)

    # -- upgrade from the live release -------------------------------------
    def test_existing_connections_survive_the_upgrade(self):
        for cid, form in (("old-secret", {"client_secret": OLD_SECRET}),
                          ("old-public", {})):
            row = S._accounts.load_access(cid + "-access")
            self.assertEqual(row["subject"], "rv_reviewer")
            new = refresh(cid + "-refresh", cid, **form)
            self.assertEqual(new.status_code, 200, new.text)
            self.assertTrue(live(new.json()["access_token"]))
        self.assertEqual(refresh("x", "old-secret").status_code, 401)

    def test_upgrade_leaves_no_clear_secret_and_can_repeat(self):
        self.assertNotIn(OLD_SECRET.encode(), ACCOUNTS.read_bytes())
        before = S._accounts.load_client("old-secret")
        self.assertEqual(accounts.AccountStore(str(ACCOUNTS))
                         .load_client("old-secret"), before)


if __name__ == "__main__":
    unittest.main()
