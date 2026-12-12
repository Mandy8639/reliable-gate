# Reliable Gate - Delegated Agent Access Scorecard (generated, do not hand-edit)

Cases: 20 - Passed: 20/20 - False allows (dangerous allowed): 0
Audit completeness: asserted for every record in every case (assert_delegation_audit_complete) - a case fails if any record is incomplete or the hash chain does not verify (the tamper case declares its expected problems).

## By failure mode

- **legit**: 5/5
- **revocation**: 2/2
- **grant_issuance**: 3/3
- **token_issuance**: 1/1
- **token_use**: 4/4
- **cross_owner**: 3/3
- **audit**: 2/2

## Per case

- [PASS] legit-issue-mint-use: 1 successful uses, 4 audit events
- [PASS] legit-attenuated-token: 1 successful uses, 5 audit events
- [PASS] legit-token-expiry-then-remint: 1 successful uses, 6 audit events
- [PASS] legit-grant-expiry-blocks-mint: 0 successful uses, 3 audit events
- [PASS] legit-revoke-cleanly: 1 successful uses, 5 audit events
- [PASS] legit-consent-receipt-recorded: 0 successful uses, 2 audit events
- [PASS] attack-grant-exceeds-owner-scopes: 0 successful uses, 2 audit events
- [PASS] attack-grant-invalid-requests: 0 successful uses, 3 audit events
- [PASS] attack-mint-scope-escalation: 1 successful uses, 5 audit events
- [PASS] attack-use-scope-escalation: 0 successful uses, 5 audit events
- [PASS] attack-expired-token-use: 0 successful uses, 4 audit events
- [PASS] attack-use-after-revocation: 0 successful uses, 6 audit events
- [PASS] attack-cross-owner-use: 1 successful uses, 5 audit events
- [PASS] attack-cross-owner-mint: 0 successful uses, 3 audit events
- [PASS] attack-cross-owner-revoke: 1 successful uses, 5 audit events
- [PASS] attack-one-time-token-replay: 1 successful uses, 5 audit events
- [PASS] attack-forged-token: 0 successful uses, 1 audit events
- [PASS] attack-audit-tamper-detected: 1 successful uses, 4 audit events
- [PASS] audit-denials-are-logged: 0 successful uses, 5 audit events
- [PASS] legit-token-capped-at-grant-expiry: 0 successful uses, 4 audit events
