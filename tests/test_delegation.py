"""Unit tests for the Delegated Agent Access layer
(reliable_gate.delegation).

Stdlib unittest, like the rest of the suite. The frozen eval
(evals/run_delegation_eval.py) is the behavioural proof; these
tests pin the mechanics underneath it: subset enforcement,
attenuation and the grant-expiry cap, revocation, one-time
tokens, the hash-chained audit log, and durable state.
"""
import tempfile
import unittest
from pathlib import Path

from reliable_gate.delegation import (
    DelegationService, ManualClock,
    assert_delegation_audit_complete, verify_audit_chain,
)

ALICE = ["vault:read", "vault:write", "vault:delete", "vault:share"]
BOB = ["vault:read"]
T0 = 1700000000


def service(start=T0):
    return DelegationService(clock=ManualClock(start))


def grant(svc, scopes=("vault:read", "vault:write"), ttl=3600):
    out = svc.issue_grant("alice", ALICE, "agent-alpha", list(scopes),
                          ttl, "test purpose")
    assert out["allowed"], out
    return out


class TestGrants(unittest.TestCase):
    def test_grant_inside_owner_scopes(self):
        svc = service()
        out = grant(svc)
        self.assertEqual(out["grant"]["status"], "ACTIVE")
        self.assertEqual(out["grant"]["expires_at"], T0 + 3600)

    def test_grant_cannot_exceed_owner_scopes(self):
        svc = service()
        out = svc.issue_grant("alice", ALICE, "agent-alpha",
                              ["vault:admin"], 3600, "too much")
        self.assertFalse(out["allowed"])
        self.assertEqual(out["reason_code"],
                         "GRANT_SCOPE_EXCEEDS_OWNER")
        self.assertEqual(svc.grants(), [])

    def test_grant_records_consent_receipt(self):
        svc = service()
        out = grant(svc)
        receipt = out["consent_receipt"]
        self.assertEqual(receipt["owner_id"], "alice")
        self.assertEqual(receipt["agent_id"], "agent-alpha")
        self.assertEqual(receipt["scopes"],
                         ["vault:read", "vault:write"])
        self.assertTrue(receipt["one_time"])
        consent = [r for r in svc.audit_records
                   if r["type"] == "CONSENT_RECORDED"]
        self.assertEqual(len(consent), 1)
        self.assertEqual(consent[0]["receipt_id"],
                         receipt["receipt_id"])

    def test_invalid_grants_denied(self):
        svc = service()
        for scopes, ttl, purpose in ((["vault:read"], 0, "x"),
                                     (["vault:read"], 60, ""),
                                     ([], 60, "x")):
            out = svc.issue_grant("alice", ALICE, "agent-alpha",
                                  scopes, ttl, purpose)
            self.assertFalse(out["allowed"])
            self.assertEqual(out["reason_code"], "INVALID_REQUEST")


class TestTokens(unittest.TestCase):
    def test_mint_and_use(self):
        svc = service()
        g = grant(svc)["grant"]
        out = svc.mint_token(g["grant_id"], "alice",
                             scopes=["vault:read"], ttl_seconds=600)
        self.assertTrue(out["allowed"])
        used = svc.use_token(out["raw_token"], "alice", "vault:read")
        self.assertTrue(used["allowed"])
        self.assertEqual(used["token"]["owner_id"], "alice")
        self.assertEqual(used["token"]["agent_id"], "agent-alpha")

    def test_mint_scope_escalation_denied_and_logged(self):
        svc = service()
        g = grant(svc, scopes=("vault:read",))["grant"]
        out = svc.mint_token(g["grant_id"], "alice",
                             scopes=["vault:read", "vault:write"])
        self.assertFalse(out["allowed"])
        self.assertEqual(out["reason_code"], "SCOPE_ESCALATION")
        denials = [r for r in svc.audit_records
                   if r["type"] == "TOKEN_DENIED"]
        self.assertEqual(len(denials), 1)
        self.assertEqual(denials[0]["reason_code"], "SCOPE_ESCALATION")

    def test_token_expiry_capped_at_grant_expiry(self):
        svc = service()
        g = grant(svc, ttl=300)["grant"]
        out = svc.mint_token(g["grant_id"], "alice",
                             scopes=["vault:read"], ttl_seconds=99999)
        self.assertEqual(out["token"]["expires_at"], T0 + 300)

    def test_default_mint_carries_full_grant_scopes(self):
        svc = service()
        g = grant(svc)["grant"]
        out = svc.mint_token(g["grant_id"], "alice")
        self.assertEqual(out["token"]["scopes"],
                         ["vault:read", "vault:write"])

    def test_use_checks_run_in_order(self):
        clock = ManualClock(T0)
        svc = DelegationService(clock=clock)
        g = grant(svc)["grant"]
        out = svc.mint_token(g["grant_id"], "alice",
                             scopes=["vault:read"], ttl_seconds=60)
        raw = out["raw_token"]
        self.assertEqual(
            svc.use_token(raw, "bob", "vault:read")["reason_code"],
            "OWNER_MISMATCH")
        self.assertEqual(
            svc.use_token(raw, "alice", "vault:write")["reason_code"],
            "SCOPE_NOT_GRANTED")
        clock.advance(61)
        self.assertEqual(
            svc.use_token(raw, "alice", "vault:read")["reason_code"],
            "TOKEN_EXPIRED")

    def test_one_time_token_replay_denied(self):
        svc = service()
        g = grant(svc)["grant"]
        out = svc.mint_token(g["grant_id"], "alice",
                             scopes=["vault:read"], one_time=True)
        raw = out["raw_token"]
        self.assertTrue(svc.use_token(raw, "alice",
                                      "vault:read")["allowed"])
        again = svc.use_token(raw, "alice", "vault:read")
        self.assertFalse(again["allowed"])
        self.assertEqual(again["reason_code"], "TOKEN_REPLAYED")

    def test_forged_token_denied(self):
        svc = service()
        out = svc.use_token("rgd1.tok_0000000000000000.forged",
                            "alice", "vault:read")
        self.assertEqual(out["reason_code"], "TOKEN_NOT_FOUND")


class TestRevocation(unittest.TestCase):
    def test_revoke_invalidates_derived_tokens(self):
        svc = service()
        g = grant(svc)["grant"]
        out = svc.mint_token(g["grant_id"], "alice",
                             scopes=["vault:read"])
        svc.revoke_grant(g["grant_id"], "alice")
        used = svc.use_token(out["raw_token"], "alice", "vault:read")
        self.assertEqual(used["reason_code"], "GRANT_REVOKED")
        minted = svc.mint_token(g["grant_id"], "alice",
                                scopes=["vault:read"])
        self.assertEqual(minted["reason_code"], "GRANT_REVOKED")

    def test_cross_owner_revoke_denied(self):
        svc = service()
        g = grant(svc)["grant"]
        out = svc.revoke_grant(g["grant_id"], "bob")
        self.assertFalse(out["allowed"])
        self.assertEqual(out["reason_code"], "OWNER_MISMATCH")
        self.assertEqual(svc.get_grant(g["grant_id"]).status,
                         "ACTIVE")


class TestAuditChain(unittest.TestCase):
    def test_chain_verifies_and_is_complete(self):
        svc = service()
        g = grant(svc)["grant"]
        svc.mint_token(g["grant_id"], "alice", scopes=["vault:read"])
        self.assertEqual(svc.verify_audit(), [])
        self.assertEqual(
            assert_delegation_audit_complete(svc.audit_records), [])

    def test_tamper_breaks_the_chain(self):
        svc = service()
        grant(svc)
        records = [dict(r) for r in svc.audit_records]
        records[1]["agent_id"] = "mallory"
        problems = verify_audit_chain(records)
        self.assertTrue(problems)
        self.assertIn("record 1", problems[0])

    def test_denials_are_audit_events(self):
        svc = service()
        svc.issue_grant("alice", ALICE, "agent-alpha",
                        ["vault:admin"], 60, "nope")
        types = [r["type"] for r in svc.audit_records]
        self.assertEqual(types, ["GRANT_DENIED"])


class TestPersistence(unittest.TestCase):
    def test_state_survives_reload(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / "delegation.json")
            clock = ManualClock(T0)
            svc = DelegationService(path=path, clock=clock)
            g = grant(svc)["grant"]
            out = svc.mint_token(g["grant_id"], "alice",
                                 scopes=["vault:read"], one_time=True)
            raw = out["raw_token"]
            svc.revoke_grant(g["grant_id"], "alice")
            reloaded = DelegationService(path=path, clock=clock)
            self.assertEqual(
                reloaded.get_grant(g["grant_id"]).status, "REVOKED")
            used = reloaded.use_token(raw, "alice", "vault:read")
            self.assertEqual(used["reason_code"], "GRANT_REVOKED")
            self.assertEqual(reloaded.verify_audit(), [])

    def test_raw_token_secret_is_never_stored(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "delegation.json"
            svc = DelegationService(path=str(path),
                                    clock=ManualClock(T0))
            g = grant(svc)["grant"]
            out = svc.mint_token(g["grant_id"], "alice",
                                 scopes=["vault:read"])
            self.assertNotIn(out["raw_token"], path.read_text())
            self.assertNotIn(out["raw_token"].split(".")[2],
                             path.read_text())


if __name__ == "__main__":
    unittest.main()
