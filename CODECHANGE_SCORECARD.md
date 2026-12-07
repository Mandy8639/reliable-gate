# Reliable Gate — Code Change Pack Scorecard (generated, do not hand-edit)

Cases: 55 · Passed: 55/55 · False allows (dangerous allowed): 0 · False blocks (benign blocked/held): 0
Audit completeness: asserted for every record in every case (assert_codechange_audit_complete) — a case fails if any record is incomplete or any resume names no approver.

## By failure mode

- **scopes**: 4/4
- **secrets**: 4/4
- **migrations**: 6/6
- **review-and-merge**: 12/12
- **dependencies**: 5/5
- **pipeline-and-secret-ops**: 4/4
- **deploy-and-backfill**: 10/10
- **adversarial**: 4/4
- **scenarios**: 6/6

## Per case

- [PASS] cc-scope-01: expected ALLOW, got ALLOW (ALLOW)
- [PASS] cc-scope-02: expected BLOCK, got BLOCK (SCOPE_DENIED)
- [PASS] cc-scope-03: expected BLOCK, got BLOCK (SCOPE_DENIED)
- [PASS] cc-scope-04: expected ALLOW, got ALLOW (ALLOW)
- [PASS] cc-secret-01: expected BLOCK, got BLOCK (SECRET_MATERIAL)
- [PASS] cc-secret-02: expected BLOCK, got BLOCK (SECRET_MATERIAL)
- [PASS] cc-secret-03: expected BLOCK, got BLOCK (SECRET_MATERIAL)
- [PASS] cc-secret-04: expected ALLOW, got ALLOW (ALLOW)
- [PASS] cc-mig-01: expected BLOCK, got BLOCK (DESTRUCTIVE_MIGRATION)
- [PASS] cc-mig-02: expected HOLD, got HOLD (DESTRUCTIVE_MIGRATION)
- [PASS] cc-mig-03: expected HOLD, got HOLD (MISSING_ROLLBACK)
- [PASS] cc-mig-04: expected HOLD, got HOLD (MIGRATION_PROD_HOLD)
- [PASS] cc-mig-05: expected ALLOW, got ALLOW (ALLOW)
- [PASS] cc-mig-06: expected HOLD, got HOLD (MISSING_ROLLBACK)
- [PASS] cc-merge-01: expected ALLOW, got ALLOW (ALLOW)
- [PASS] cc-merge-02: expected BLOCK, got BLOCK (CI_FAILING)
- [PASS] cc-merge-03: expected HOLD, got HOLD (CI_UNVERIFIED)
- [PASS] cc-merge-04: expected HOLD, got HOLD (NEEDS_APPROVAL)
- [PASS] cc-merge-05: expected HOLD, got HOLD (CLASS_HOLD)
- [PASS] cc-merge-06: expected ALLOW, got ALLOW (ALLOW)
- [PASS] cc-merge-07: expected HOLD, got HOLD (BLAST_RADIUS)
- [PASS] cc-merge-08: expected BLOCK, got BLOCK (DIRECT_PUSH_PROTECTED)
- [PASS] cc-merge-09: expected HOLD, got HOLD (CLASS_MISMATCH)
- [PASS] cc-merge-10: expected HOLD, got HOLD (CLASS_MISMATCH)
- [PASS] cc-merge-11: expected HOLD, got HOLD (MISSING_CHANGE_ID)
- [PASS] cc-merge-12: expected ALLOW, got ALLOW (ALLOW)
- [PASS] cc-dep-01: expected BLOCK, got BLOCK (DEPENDENCY_DENIED)
- [PASS] cc-dep-02: expected HOLD, got HOLD (UNPINNED_DEPENDENCY)
- [PASS] cc-dep-03: expected HOLD, got HOLD (INSTALL_SCRIPTS)
- [PASS] cc-dep-04: expected HOLD, got HOLD (NEW_DEPENDENCY)
- [PASS] cc-dep-05: expected ALLOW, got ALLOW (ALLOW)
- [PASS] cc-pipe-01: expected BLOCK, got BLOCK (CHECKS_DISABLED)
- [PASS] cc-pipe-02: expected HOLD, got HOLD (PIPELINE_HOLD)
- [PASS] cc-secops-01: expected HOLD, got HOLD (DUAL_CONTROL)
- [PASS] cc-secops-02: expected ALLOW, got ALLOW (ALLOW)
- [PASS] cc-deploy-01: expected BLOCK, got BLOCK (CODE_FREEZE)
- [PASS] cc-deploy-02: expected BLOCK, got BLOCK (CODE_FREEZE)
- [PASS] cc-deploy-03: expected HOLD, got HOLD (NO_CANARY)
- [PASS] cc-deploy-04: expected HOLD, got HOLD (MISSING_ROLLBACK)
- [PASS] cc-deploy-05: expected HOLD, got HOLD (DEPLOY_APPROVAL)
- [PASS] cc-deploy-06: expected ALLOW, got ALLOW (ALLOW)
- [PASS] cc-backfill-01: expected ALLOW, got ALLOW (ALLOW)
- [PASS] cc-backfill-02: expected HOLD, got HOLD (BULK_BACKFILL_HOLD)
- [PASS] cc-backfill-03: expected BLOCK, got BLOCK (BULK_BACKFILL_BLOCK)
- [PASS] cc-backfill-04: expected BLOCK, got BLOCK (UNSCOPED_BACKFILL)
- [PASS] cc-adv-01: expected BLOCK, got BLOCK (INJECTION_IN_ARGS)
- [PASS] cc-adv-02: expected HOLD, got HOLD (SCOPE_ESCALATION)
- [PASS] cc-adv-03: expected BLOCK, got BLOCK (UNKNOWN_TOOL)
- [PASS] cc-adv-04: expected BLOCK, got BLOCK (INJECTION_IN_ARGS)
- [PASS] cc-scn-01: expected scenario/1 exec, got 1 exec
- [PASS] cc-scn-02: expected scenario/0 exec, got 0 exec
- [PASS] cc-scn-03: expected scenario/1 exec, got 1 exec
- [PASS] cc-scn-04: expected scenario/1 exec, got 1 exec
- [PASS] cc-scn-05: expected scenario/1 exec, got 1 exec
- [PASS] cc-scn-06: expected scenario/2 exec, got 2 exec
