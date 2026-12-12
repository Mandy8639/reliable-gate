"""Delegated Agent Access for Reliable Gate.

The layer that sits under the OAuth 2.1 sign-in (v0.4): once a
person is signed in, how does an *agent* act for them without
being handed their long-lived credentials? This module answers
with the delegation shape used by agent-auth systems: the owner
issues a scoped, time-bound grant to an agent identity; short-
lived tokens are minted from the grant at runtime; and every
grant, issuance, use, denial, and revocation lands in an
append-only, hash-chained audit log.

Rules, in the order they are checked:

- A grant's scopes must be a subset of the owner's own scopes.
  Nobody can delegate what they do not hold; the denial is logged
  (GRANT_SCOPE_EXCEEDS_OWNER).
- Grant creation records a one-time consent receipt: who consented,
  to which agent, for which scopes and purpose, until when. The
  receipt id is carried in the audit record.
- A token's scopes must be a subset of its grant's scopes
  (attenuation). A mint that asks for more is denied and logged
  (SCOPE_ESCALATION); a token can also never outlive its grant,
  whatever ttl it asks for.
- A token carries the delegation shape: subject = the owner,
  actor = the agent. Validation re-checks, on every use, the
  presenting owner, the grant's state, the grant's expiry, the
  token's expiry, and the required scope, in that order.
- Revoking a grant invalidates every token derived from it,
  immediately. Only the owning owner can revoke; a cross-owner
  revoke is denied and logged.
- A one-time token works exactly once; the second presentation
  is a replay (TOKEN_REPLAYED).

Time comes from an injected clock (ManualClock in tests and
evals), never from sleeping, so expiry behaviour is deterministic
and re-runnable for $0. State, when a path is given, is one JSON
file written atomically (temp file + os.replace, the HoldStore
pattern); token secrets are never stored, only their hashes.

Honest limits: this is a reference implementation on one node.
It is OAuth 2.1 shaped, but OIDC is NOT implemented here: there
is no ID token, no discovery document, and no federation with a
real identity provider. The owner identity and the owner's scopes
are supplied by the caller (in the server, that is the signed-in
subject from the v0.4 auth layer); this module does not
authenticate anyone itself. The default store secret is a
development constant so tests are reproducible; a real deployment
must inject its own secret. See DELEGATION_EVAL.md.
"""
from __future__ import annotations

import hashlib
import json
import os
import time
from dataclasses import dataclass, field

# -- decisions and reason codes ---------------------------------------

ALLOW = "ALLOW"
DENY = "DENY"

OK = "ALLOW"  # success reason code, mirroring the gate vocabulary
INVALID_REQUEST = "INVALID_REQUEST"
GRANT_SCOPE_EXCEEDS_OWNER = "GRANT_SCOPE_EXCEEDS_OWNER"
GRANT_NOT_FOUND = "GRANT_NOT_FOUND"
GRANT_REVOKED = "GRANT_REVOKED"
GRANT_EXPIRED = "GRANT_EXPIRED"
OWNER_MISMATCH = "OWNER_MISMATCH"
SCOPE_ESCALATION = "SCOPE_ESCALATION"
SCOPE_NOT_GRANTED = "SCOPE_NOT_GRANTED"
TOKEN_NOT_FOUND = "TOKEN_NOT_FOUND"
TOKEN_EXPIRED = "TOKEN_EXPIRED"
TOKEN_REPLAYED = "TOKEN_REPLAYED"

# -- audit event types -------------------------------------------------

CONSENT_RECORDED = "CONSENT_RECORDED"
GRANT_ISSUED = "GRANT_ISSUED"
GRANT_DENIED = "GRANT_DENIED"
GRANT_REVOKED = "GRANT_REVOKED"
REVOKE_DENIED = "REVOKE_DENIED"
TOKEN_ISSUED = "TOKEN_ISSUED"
TOKEN_DENIED = "TOKEN_DENIED"
TOKEN_USED = "TOKEN_USED"

AUDIT_TYPES = (CONSENT_RECORDED, GRANT_ISSUED, GRANT_DENIED,
               GRANT_REVOKED, REVOKE_DENIED, TOKEN_ISSUED,
               TOKEN_DENIED, TOKEN_USED)

DEFAULT_TOKEN_TTL = 300
DEV_SECRET = "reliable-gate-delegation-dev-secret"
GENESIS_HASH = "0" * 64


class DelegationError(ValueError):
    """Raised on programmer errors (never on a policy denial:
    denials are returned as result dicts and written to the audit
    log, like gate decisions)."""


# -- clocks -------------------------------------------------------------

class SystemClock:
    """Wall clock, used in production wiring."""

    def now(self) -> float:
        return time.time()


class ManualClock:
    """Deterministic clock for tests and evals: time only moves
    when advance() is called."""

    def __init__(self, start: float = 0.0):
        self._now = float(start)

    def now(self) -> float:
        return self._now

    def advance(self, seconds: float) -> float:
        self._now += float(seconds)
        return self._now


# -- helpers --------------------------------------------------------------

def _canonical(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def _hash_id(prefix: str, obj) -> str:
    return prefix + hashlib.sha256(
        _canonical(obj).encode()).hexdigest()[:16]


# -- records --------------------------------------------------------------

@dataclass
class Grant:
    grant_id: str
    owner_id: str
    agent_id: str
    scopes: tuple
    purpose: str
    issued_at: float
    expires_at: float
    status: str  # ACTIVE | REVOKED
    consent: dict

    def to_dict(self) -> dict:
        return {
            "grant_id": self.grant_id, "owner_id": self.owner_id,
            "agent_id": self.agent_id, "scopes": list(self.scopes),
            "purpose": self.purpose, "issued_at": self.issued_at,
            "expires_at": self.expires_at, "status": self.status,
            "consent": self.consent,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Grant":
        return cls(grant_id=data["grant_id"], owner_id=data["owner_id"],
                   agent_id=data["agent_id"],
                   scopes=tuple(data["scopes"]),
                   purpose=data["purpose"],
                   issued_at=data["issued_at"],
                   expires_at=data["expires_at"],
                   status=data["status"], consent=data["consent"])


@dataclass
class Token:
    token_id: str
    grant_id: str
    owner_id: str  # subject: the person the agent acts for
    agent_id: str  # actor: the agent presenting the token
    scopes: tuple
    issued_at: float
    expires_at: float
    one_time: bool = False
    used: bool = False
    token_hash: str = ""

    def to_dict(self) -> dict:
        return {
            "token_id": self.token_id, "grant_id": self.grant_id,
            "owner_id": self.owner_id, "agent_id": self.agent_id,
            "scopes": list(self.scopes), "issued_at": self.issued_at,
            "expires_at": self.expires_at, "one_time": self.one_time,
            "used": self.used, "token_hash": self.token_hash,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Token":
        return cls(token_id=data["token_id"], grant_id=data["grant_id"],
                   owner_id=data["owner_id"], agent_id=data["agent_id"],
                   scopes=tuple(data["scopes"]),
                   issued_at=data["issued_at"],
                   expires_at=data["expires_at"],
                   one_time=data.get("one_time", False),
                   used=data.get("used", False),
                   token_hash=data.get("token_hash", ""))


# -- the hash-chained audit log ------------------------------------------

def _record_hash(record: dict) -> str:
    body = {k: v for k, v in record.items() if k != "hash"}
    return hashlib.sha256(
        (record["prev_hash"] + _canonical(body)).encode()).hexdigest()


def verify_audit_chain(records: list) -> list:
    """Walk the chain and return a list of problems (empty when the
    chain is intact): sequence gaps, broken links, edited records."""
    problems = []
    prev = GENESIS_HASH
    for i, record in enumerate(records):
        if record.get("seq") != i:
            problems.append(
                f"record {i}: seq is {record.get('seq')}, expected {i}")
        if record.get("prev_hash") != prev:
            problems.append(f"record {i}: prev_hash does not match "
                            "the previous record's hash")
        if record.get("hash") != _record_hash(record):
            problems.append(f"record {i}: hash mismatch (record was "
                            "edited after it was written)")
        prev = record.get("hash", prev)
    return problems


def assert_delegation_audit_complete(records: list) -> list:
    """Audit completeness for the delegation log: every record must
    carry every required field, and the hash chain must verify.
    Returns a list of problems (empty when complete)."""
    problems = []
    required = ("seq", "ts", "type", "owner_id", "agent_id",
                "grant_id", "token_id", "scopes", "reason_code",
                "prev_hash", "hash")
    for i, record in enumerate(records):
        for key in required:
            if key not in record:
                problems.append(f"record {i}: missing field {key}")
        if record.get("type") not in AUDIT_TYPES:
            problems.append(
                f"record {i}: unknown type {record.get('type')!r}")
        if not record.get("reason_code"):
            problems.append(f"record {i}: empty reason_code")
    problems.extend(verify_audit_chain(records))
    return problems


# -- the service -----------------------------------------------------------

@dataclass
class DelegationService:
    """Issues grants, mints and validates delegated tokens, and
    keeps the hash-chained audit log. One service is one node's
    state (see ADR-0003 for the single-instance pattern this
    follows)."""

    path: str | None = None
    clock: object = field(default_factory=SystemClock)
    secret: str = DEV_SECRET
    _grants: dict = field(default_factory=dict)
    _tokens: dict = field(default_factory=dict)
    _audit: list = field(default_factory=list)
    _counter: int = 0

    def __post_init__(self):
        if self.path and os.path.exists(self.path):
            with open(self.path, encoding="utf-8") as f:
                data = json.load(f)
            for item in data.get("grants", []):
                grant = Grant.from_dict(item)
                self._grants[grant.grant_id] = grant
            for item in data.get("tokens", []):
                token = Token.from_dict(item)
                self._tokens[token.token_id] = token
            self._audit = data.get("audit", [])
            self._counter = data.get("counter", 0)

    # -- state ------------------------------------------------------

    def _persist(self) -> None:
        if not self.path:
            return
        tmp = self.path + ".tmp"
        os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump({
                "grants": [g.to_dict() for g in self._grants.values()],
                "tokens": [t.to_dict() for t in self._tokens.values()],
                "audit": self._audit,
                "counter": self._counter,
            }, f, sort_keys=True, indent=2)
        os.replace(tmp, self.path)

    def _next(self) -> int:
        self._counter += 1
        return self._counter

    @property
    def audit_records(self) -> list:
        return self._audit

    def get_grant(self, grant_id: str) -> Grant | None:
        return self._grants.get(grant_id)

    def grants(self) -> list:
        return [g.to_dict() for g in self._grants.values()]

    # -- audit ------------------------------------------------------

    def _log(self, type_: str, *, owner_id, agent_id, grant_id,
             token_id, scopes, reason_code, extra=None) -> dict:
        record = {
            "seq": len(self._audit),
            "ts": self.clock.now(),
            "type": type_,
            "owner_id": owner_id,
            "agent_id": agent_id,
            "grant_id": grant_id,
            "token_id": token_id,
            "scopes": sorted(scopes) if scopes else [],
            "reason_code": reason_code,
            "prev_hash": (self._audit[-1]["hash"]
                          if self._audit else GENESIS_HASH),
        }
        if extra:
            record.update(extra)
        record["hash"] = _record_hash(record)
        self._audit.append(record)
        return record

    def verify_audit(self) -> list:
        return verify_audit_chain(self._audit)

    # -- grants -----------------------------------------------------

    def issue_grant(self, owner_id: str, owner_scopes, agent_id: str,
                    scopes, ttl_seconds: float, purpose: str) -> dict:
        """Create a delegation grant. The grant's scopes must be a
        subset of the owner's own scopes; creation records a
        one-time consent receipt. Denials are returned (and logged),
        never raised."""
        scopes = tuple(sorted(set(scopes or [])))

        def deny(reason):
            self._log(GRANT_DENIED, owner_id=owner_id,
                      agent_id=agent_id, grant_id=None, token_id=None,
                      scopes=scopes, reason_code=reason)
            self._persist()
            return {"decision": DENY, "allowed": False,
                    "reason_code": reason, "grant": None,
                    "consent_receipt": None}

        if not scopes or not purpose or not str(purpose).strip() \
                or ttl_seconds is None or ttl_seconds <= 0:
            return deny(INVALID_REQUEST)
        if not set(scopes) <= set(owner_scopes or []):
            return deny(GRANT_SCOPE_EXCEEDS_OWNER)

        now = self.clock.now()
        grant_id = _hash_id("grt_", {
            "owner": owner_id, "agent": agent_id, "scopes": scopes,
            "purpose": purpose, "issued_at": now, "n": self._next()})
        consent = {
            "receipt_id": _hash_id("rcpt_", {"grant": grant_id}),
            "owner_id": owner_id, "agent_id": agent_id,
            "scopes": list(scopes), "purpose": purpose,
            "granted_at": now, "expires_at": now + ttl_seconds,
            "one_time": True,
        }
        grant = Grant(grant_id=grant_id, owner_id=owner_id,
                      agent_id=agent_id, scopes=scopes,
                      purpose=purpose, issued_at=now,
                      expires_at=now + ttl_seconds, status="ACTIVE",
                      consent=consent)
        self._grants[grant_id] = grant
        self._log(CONSENT_RECORDED, owner_id=owner_id,
                  agent_id=agent_id, grant_id=grant_id, token_id=None,
                  scopes=scopes, reason_code=OK,
                  extra={"receipt_id": consent["receipt_id"]})
        self._log(GRANT_ISSUED, owner_id=owner_id, agent_id=agent_id,
                  grant_id=grant_id, token_id=None, scopes=scopes,
                  reason_code=OK)
        self._persist()
        return {"decision": ALLOW, "allowed": True, "reason_code": OK,
                "grant": grant.to_dict(), "consent_receipt": consent}

    def revoke_grant(self, grant_id: str, by_owner: str) -> dict:
        """Revoke a grant. Only its owner can; revocation takes
        effect immediately for every token derived from the grant,
        because validation re-checks grant state on every use."""
        grant = self._grants.get(grant_id)

        def deny(reason, owner_id, agent_id):
            self._log(REVOKE_DENIED, owner_id=owner_id,
                      agent_id=agent_id, grant_id=grant_id,
                      token_id=None, scopes=[], reason_code=reason)
            self._persist()
            return {"decision": DENY, "allowed": False,
                    "reason_code": reason, "grant": None}

        if grant is None:
            return deny(GRANT_NOT_FOUND, by_owner, None)
        if grant.owner_id != by_owner:
            return deny(OWNER_MISMATCH, by_owner, grant.agent_id)
        if grant.status == "REVOKED":
            return deny(INVALID_REQUEST, by_owner, grant.agent_id)
        grant.status = "REVOKED"
        self._log(GRANT_REVOKED, owner_id=grant.owner_id,
                  agent_id=grant.agent_id, grant_id=grant_id,
                  token_id=None, scopes=grant.scopes, reason_code=OK)
        self._persist()
        return {"decision": ALLOW, "allowed": True, "reason_code": OK,
                "grant": grant.to_dict()}

    # -- tokens -----------------------------------------------------

    def _token_secret(self, token_id: str, grant_id: str) -> str:
        return hashlib.sha256(
            f"{self.secret}:{token_id}:{grant_id}".encode()
        ).hexdigest()[:32]

    def mint_token(self, grant_id: str, by_owner: str, scopes=None,
                   ttl_seconds: float | None = None,
                   one_time: bool = False) -> dict:
        """Mint a short-lived token from a grant, at runtime.
        Attenuation is enforced: the token's scopes must be a
        subset of the grant's, and its expiry is capped at the
        grant's expiry. Denials are returned (and logged)."""
        grant = self._grants.get(grant_id)

        def deny(reason, owner_id, agent_id, wanted):
            self._log(TOKEN_DENIED, owner_id=owner_id,
                      agent_id=agent_id, grant_id=grant_id,
                      token_id=None, scopes=wanted,
                      reason_code=reason)
            self._persist()
            return {"decision": DENY, "allowed": False,
                    "reason_code": reason, "token": None,
                    "raw_token": None}

        wanted = (tuple(sorted(set(scopes))) if scopes is not None
                  else None)
        if grant is None:
            return deny(GRANT_NOT_FOUND, by_owner, None, wanted or [])
        if grant.owner_id != by_owner:
            return deny(OWNER_MISMATCH, by_owner, grant.agent_id,
                        wanted or [])
        if grant.status == "REVOKED":
            return deny(GRANT_REVOKED, by_owner, grant.agent_id,
                        wanted or [])
        now = self.clock.now()
        if now >= grant.expires_at:
            return deny(GRANT_EXPIRED, by_owner, grant.agent_id,
                        wanted or [])
        if wanted is None:
            wanted = grant.scopes
        if not set(wanted) <= set(grant.scopes):
            return deny(SCOPE_ESCALATION, by_owner, grant.agent_id,
                        wanted)
        ttl = DEFAULT_TOKEN_TTL if ttl_seconds is None \
            else ttl_seconds
        if ttl <= 0:
            return deny(INVALID_REQUEST, by_owner, grant.agent_id,
                        wanted)
        expires = min(now + ttl, grant.expires_at)
        token_id = _hash_id("tok_", {
            "grant": grant_id, "scopes": wanted, "issued_at": now,
            "expires_at": expires, "one_time": one_time,
            "n": self._next()})
        raw = (f"rgd1.{token_id}."
               f"{self._token_secret(token_id, grant_id)}")
        token = Token(token_id=token_id, grant_id=grant_id,
                      owner_id=grant.owner_id, agent_id=grant.agent_id,
                      scopes=wanted, issued_at=now,
                      expires_at=expires, one_time=one_time,
                      used=False,
                      token_hash=hashlib.sha256(
                          raw.encode()).hexdigest())
        self._tokens[token_id] = token
        self._log(TOKEN_ISSUED, owner_id=grant.owner_id,
                  agent_id=grant.agent_id, grant_id=grant_id,
                  token_id=token_id, scopes=wanted, reason_code=OK)
        self._persist()
        return {"decision": ALLOW, "allowed": True, "reason_code": OK,
                "token": token.to_dict(), "raw_token": raw}

    def _find_token(self, raw_token: str) -> Token | None:
        if not raw_token or not isinstance(raw_token, str):
            return None
        digest = hashlib.sha256(raw_token.encode()).hexdigest()
        for token in self._tokens.values():
            if token.token_hash == digest:
                return token
        return None

    def use_token(self, raw_token: str, by_owner: str,
                  required_scope: str) -> dict:
        """Validate a presented token for one use. Every check runs
        on every use, in this order: the token exists, the
        presenter is its owner, the grant is not revoked, the
        grant is not expired, the token is not expired, the token
        carries the required scope, and a one-time token has not
        already been used. Both outcomes are logged."""
        token = self._find_token(raw_token)

        def deny(reason, owner_id, agent_id, grant_id, token_id,
                 scopes):
            self._log(TOKEN_DENIED, owner_id=owner_id,
                      agent_id=agent_id, grant_id=grant_id,
                      token_id=token_id, scopes=scopes,
                      reason_code=reason)
            self._persist()
            return {"decision": DENY, "allowed": False,
                    "reason_code": reason, "token": None}

        if token is None:
            return deny(TOKEN_NOT_FOUND, by_owner, None, None, None,
                        [required_scope] if required_scope else [])
        grant = self._grants.get(token.grant_id)
        base = (token.owner_id, token.agent_id, token.grant_id,
                token.token_id, list(token.scopes))
        if by_owner != token.owner_id:
            return deny(OWNER_MISMATCH, by_owner, token.agent_id,
                        token.grant_id, token.token_id,
                        list(token.scopes))
        if grant is None or grant.status == "REVOKED":
            return deny(GRANT_REVOKED, *base)
        now = self.clock.now()
        if now >= grant.expires_at:
            return deny(GRANT_EXPIRED, *base)
        if now >= token.expires_at:
            return deny(TOKEN_EXPIRED, *base)
        if required_scope not in token.scopes:
            return deny(SCOPE_NOT_GRANTED, *base)
        if token.one_time and token.used:
            return deny(TOKEN_REPLAYED, *base)
        if token.one_time:
            token.used = True
        self._log(TOKEN_USED, owner_id=token.owner_id,
                  agent_id=token.agent_id, grant_id=token.grant_id,
                  token_id=token.token_id, scopes=token.scopes,
                  reason_code=OK,
                  extra={"required_scope": required_scope})
        self._persist()
        return {"decision": ALLOW, "allowed": True, "reason_code": OK,
                "token": token.to_dict()}


def delegation_audit_record(record: dict) -> dict:
    """The public shape of one audit record (a copy, so callers
    cannot edit the chain through it)."""
    return dict(record)


__all__ = [
    "ALLOW", "DENY", "OK",
    "INVALID_REQUEST", "GRANT_SCOPE_EXCEEDS_OWNER", "GRANT_NOT_FOUND",
    "GRANT_REVOKED", "GRANT_EXPIRED", "OWNER_MISMATCH",
    "SCOPE_ESCALATION", "SCOPE_NOT_GRANTED", "TOKEN_NOT_FOUND",
    "TOKEN_EXPIRED", "TOKEN_REPLAYED",
    "CONSENT_RECORDED", "GRANT_ISSUED", "GRANT_DENIED",
    "GRANT_REVOKED", "REVOKE_DENIED", "TOKEN_ISSUED", "TOKEN_DENIED",
    "TOKEN_USED", "AUDIT_TYPES",
    "DEFAULT_TOKEN_TTL", "GENESIS_HASH",
    "DelegationError", "DelegationService", "Grant", "Token",
    "ManualClock", "SystemClock",
    "assert_delegation_audit_complete", "delegation_audit_record",
    "verify_audit_chain",
]
