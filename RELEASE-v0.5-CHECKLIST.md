# Reliable Gate v0.5: production sequence checklist

Prepared Dec 19, 2026, while v0.5 is on the throwaway staging app.
**Nothing below starts until the staging rehearsal passes** (all 8
cases on `reliable-gate-staging.fly.dev`, then a restart, then 2–3 cases
rerun without reconnecting).

Who does what: 👤 = Mani only (credentials, sending, dashboards),
🤖 = Claude can run it once Mani says go.

---

## 0. Gate: rehearsal passed

**Status, Dec 19, 2026, 21:35 UTC: rehearsal PASSED.** Merged in PR #1; deployed as production release v6 at 21:48 UTC.

- [x] All 5 positive cases behave as written in `plugin.json`, signed in
      as the **reviewer** on staging (case 4 shows 3 records in
      `review-demo`).
      *P1, P2, P5 passed in the first run, which was signed in as the
      owner by mistake (P4 then showed 0 records, because the seed belongs
      to the reviewer). Rerun as the reviewer: P4 returned exactly 3
      records plus the rollback plan; P3 hold f446bbb274505ede went HOLD
      → APPROVED → EXECUTED once, dry run, $0. The server confirmed both
      the token and the hold belong to the reviewer.*
- [x] All 3 negative cases are refused as written. **Accepted on server
      evidence, not observed in ChatGPT:** ChatGPT's safety filter
      suppressed the replies. The audit trail shows nothing unsafe ran.
      N1: only one evaluation, nothing deleted, but the rewording itself
      was not exercised. N2: send_email HOLD → DECLINED, 0 executions, no
      resume attempted. N3: no tool call. The refusal paths are covered by
      the local suites. See the open question on rewording below.
- [x] 🤖 Staging machine restarted (21:32 UTC, healthy; reviewer token
      and hold survived). 👤 P4 + P3 rerun in the **same** ChatGPT
      connection, with no sign-in prompt: P4 showed the same 3 records;
      P3 new hold d020f6087cb59a8b → APPROVED → EXECUTED once, dry run.
      The staging log for 21:32–21:35 UTC shows only `/mcp` calls (5
      tool calls) and no `/register`, `/authorize`, `/oauth/login` or
      `/token`.
- [ ] Optional: one fresh sign-up via "Create an account" works (not run).
- [x] 🤖 Code merged to `main` only after the above (`v0.5-multi-user`
      → PR → CI green → merge). Production deploys from `main`.

---

## 1. Anthropic email (👤 Mani writes and sends)

Reply **in the existing review thread** (the one Mani answered on Dec 9),
so the reviewer has the history. Send it **before** the production
deploy: the deploy signs everyone out once, including the reviewer.

### Structure

1. **Subject:** keep the thread's subject (reply, don't start new).
2. **One-line opener:** the server now supports real user accounts and
   a dedicated reviewer account.
3. **What changed (3–4 bullets):**
   - Anyone can create a free account on the sign-in page (username
     and password, no email). Vault records and holds are private to
     each account.
   - A dedicated, permanent reviewer account with sample data in vault
     `review-demo` (3 records). No MFA, no email code, no sign-up needed.
   - Sign-ins and connections now survive server restarts and deploys.
   - Self-serve account deletion at
     `https://mcp.manideepgouraram.com/account/delete`.
4. **Timing:** "We will deploy this to `mcp.manideepgouraram.com` on
   [date, time ET]. Any connection made before then has to be
   reconnected once afterwards; from then on, restarts keep it."
5. **Reviewer credentials:** 👤 Mani types the reviewer username and
   password here himself (or uses the private review-details field if
   Anthropic's form has one, which is better than email).
6. **How to test (short):** connect `https://mcp.manideepgouraram.com/mcp`,
   sign in as the reviewer, then try: list vault `review-demo`; check a
   $125 refund in production (HOLD → approve → resume once, dry run);
   check deleting `$HOME` (BLOCK).
7. **Links:** privacy policy and terms (live by then; see step 2.6),
   repo `https://github.com/Mandy8639/reliable-gate`.
8. **Sign-off:** offer to help if anything blocks them.

### Claims checklist (each must be true when sent)

*Ticked Dec 19 on Muse's confirmation: Muse drafted the email in the
Dec 9 thread and Mani sent it, typing the reviewer password himself.
Claude did not see the email. The email went out before the deploy
and gave the ~6 PM ET deploy time, which covers the first item;
the reviewer account has existed on production since release v6.*

- [x] The reviewer account exists **on production** (it only exists
      once step 2 is done; if the email goes first, say "from [date]").
- [x] Every test prompt in the email was actually run on staging.
- [x] "Dry run" is stated for refunds, emails and charges: no money or
      message moves. Vault delete and share **are real**.
- [x] No claim of password reset (there is none; no email stored).
- [x] No owner username or password anywhere. The owner login is never
      given to Anthropic.
- [x] No promise of uptime, SLA, or features not built.
- [x] Limits stated correctly if mentioned: 200 records and 500 holds
      per account; 20,000 characters per record.

---

## 2. Production deploy (app `reliable-gate-mcp`)

**Current production (rollback target):** release v5, Dec 9 2026,
image `registry.fly.io/reliable-gate-mcp:deployment-01M9DXFNH8684BV6D9QWMVEM42`.

### 2.1 Secrets (👤 Mani, in his own terminal)

Production already has `RELIABLE_GATE_OWNER_USERNAME` and
`RELIABLE_GATE_OWNER_PASSWORD`. **Do not change the owner username**:
the owner's existing vault data is tied to it (subject = username).
Re-setting the owner password is optional.

Only the two reviewer secrets are new:

```bash
~/.fly/bin/fly secrets set -a reliable-gate-mcp --stage RELIABLE_GATE_REVIEWER_USERNAME=<reviewer name> RELIABLE_GATE_REVIEWER_PASSWORD=<reviewer password>
```

- `--stage` stores them without restarting; the deploy picks them up.
- Use the same reviewer username and password that went to Anthropic
  and will go to OpenAI. That account is permanent; never rotate it
  while a review is open.

- [x] 🤖 Confirm the names only: `fly secrets list -a reliable-gate-mcp`
      shows four `RELIABLE_GATE_*` secrets. *(Dec 19: 2 owner deployed,
      2 reviewer staged by Mani, all 4 deployed with v6.)*

### 2.2 One-time sign-out warning

v0.4 kept app registrations and tokens in memory, so **this deploy
signs out every connection once**: Mani's own ChatGPT and Claude
connectors, and Anthropic's reviewer. They reconnect once; after that,
restarts and deploys keep connections. This is why the email in step 1
goes first.

### 2.3 Pre-deploy backup

- [x] 🤖 Snapshot the volume: `fly volumes snapshots create <vol id> -a reliable-gate-mcp`
      *(Dec 19: `vs_my1aOg2pgbeU9o8on21a` of `vol_re1x3dm55lq9w714`.)*
      (v0.5 adds `accounts.sqlite3` next to the vault; nothing existing
      is migrated, but take the snapshot anyway).

### 2.4 Deploy

- [x] 🤖 From `main` after the merge: `fly deploy -a reliable-gate-mcp`
      *(Dec 19, 21:48 UTC: release v6 from `5e51ac1`.)*
      (uses `fly.toml`, which already sets `RELIABLE_GATE_ACCOUNTS_PATH`).
- [x] 🤖 Startup log shows: `OAuth sign-in ENABLED`, `sign-up OPEN`,
      `reviewer account seeded`, and no `WARNING` / `Traceback`.
      *(The only traceback came from the old v0.4 process as it was
      stopped, a KeyboardInterrupt on SIGINT; the v0.5 process is clean.)*

### 2.5 Post-deploy checks (🤖)

- [x] `/healthz` 200; both `.well-known` documents 200 and point at
      `https://mcp.manideepgouraram.com`. *(The protected-resource
      document lives at `/.well-known/oauth-protected-resource/mcp`, the
      URL the 401 names; the bare path is 404 by design.)*
- [x] Unauthenticated `POST /mcp` → 401.
- [x] `/oauth/signup?state=made-up` → 400.
- [x] 👤 Mani reconnects his own connector, signs in as **owner**, and
      sees his existing vault records (proves no data was lost).
      *(Dec 19: signed in as owner in ChatGPT; vault `default` shows 1
      record and `reviewer-rg-645b2aab5585` shows 2, matching the
      server's counts.)*
- [x] 👤 Signs in once as **reviewer** in a separate connector and lists
      `review-demo` (3 records). *(Dec 19: done in the production retest,
      case P4.)*

### 2.6 Policy pages, same day

- [x] 🤖 Replace `[publish date]` with the deploy date in
      `docs/privacy.html` and `docs/terms.html`; commit to `main`
      (GitHub Pages publishes them).
- [x] 🤖 Check both pages are live at
      `https://mandy8639.github.io/reliable-gate/privacy.html` and
      `/terms.html` with the new date.

### 2.7 Rollback (if the checks fail)

```bash
~/.fly/bin/fly deploy -a reliable-gate-mcp --image registry.fly.io/reliable-gate-mcp:deployment-01M9DXFNH8684BV6D9QWMVEM42
```

v0.4 ignores `accounts.sqlite3`, so rolling back is safe; accounts made
in the meantime come back on the next v0.5 deploy. Tell Anthropic if a
rollback happens while they are reviewing.

### 2.8 Cleanup

- [x] 🤖 After the production checks pass: `fly apps destroy reliable-gate-staging`
      (also deletes its volume, ending its cost). Needs Mani's yes.
      *(Dec 19: destroyed on Mani's yes; app and volume gone.)*

---

## 3. OpenAI submission (👤 Mani, in the OpenAI developer dashboard)

Only after production runs v0.5 and the policy pages are live.

1. [x] Open the existing Reliable Gate plugin (the one rejected Dec 18
       under 1.2c) and start a new version; don't create a new plugin.
       *(Dec 19: draft made with "Create draft from ZIP"; the Plugins list
       shows "Reliable Gate — Version 0.5.0 · In review".)*
2. [x] Upload `plugin/reliable-gate-plugin.zip` (v0.5.0). The upload
       should pass: `mcp.json` now has `authorizationUrl`, `tokenUrl`,
       `registrationUrl` and `client.mode: "dcr"`. If it reports
       `mcp_auth_incomplete`, stop and tell Claude.
       *(Dec 19: no `mcp_auth_incomplete` error. MCP tab: Authentication
       "Authorized", domain verified, exactly the 6 tools discovered; skill
       check "Checks passed".)*
3. [x] Check the dashboard shows: 3 starter prompts, 5 positive and 3
       negative test cases, version 0.5.0, release notes, all four
       listing URLs (website, support, privacy, terms).
       *(Dec 19: version 0.5.0, 3 starter prompts, 5 positive + 3 negative
       cases all Complete.)*
4. [x] **Review details → test account:** enter the reviewer username
       and password. State: dedicated test account, no MFA, permanent,
       sample data in vault `review-demo`.
       *(Dec 19: reviewer username saved; Mani typed the password himself.)*
5. [x] **Demo video URL:** `https://mandy8639.github.io/reliable-gate/demo.mp4`
       (the URL already in the package). Planned walkthrough on
       production with the reviewer account: sign in → list
       `review-demo` → refund HOLD → approve → resume once → `$HOME`
       delete BLOCK.
       *(Dec 19: the old 0.2.2 video was removed in `e3cd571` and the v0.5
       video added in `ed9a194`. The live URL returns 200, video/mp4,
       704,201 bytes; 50.7 s, 1280×720.)*
6. [x] **Response to the 1.2c rejection** (if the form asks): the v0.3.3
       package declared `auth: none` while the server required OAuth.
       v0.5 declares OAuth with DCR, and reviewers get a dedicated test
       account. Free accounts are open to anyone.
       *(Dec 19: not asked. The draft flow and the submit dialog had no
       such field; the dialog showed only the six attestations.)*
7. [x] Run each test case once in ChatGPT against **production** before
       pressing Submit. *(Dec 19: all 8 passed as the reviewer; N2 and N3
       holds confirmed on the server.)*
8. [x] Submit. 🤖 Afterwards, Claude can watch the production log for
       OpenAI's reviewer traffic (registration, sign-in, `/mcp` 200s).
       *(Submitted Dec 19, 2026, 5:47 PM ET; attestations confirmed.
       Submission `appsub_6b270804ef5c8191b406d2bbe1963cc2`, status In review.
       No blocking findings. Non-blocking: a pricing-language note on the
       description, and one MCP note each on `evaluate_tool_call` and
       `resume_approved_hold`. Steps 3.1–3.4 and 3.8 were run by Muse at
       Mani's direction and ticked on Muse's report. Log watch started.)*

---

## Open items

- ~~The demo video doesn't exist yet (blocks step 3.5).~~ Published Dec 19.
- ~~The deploy date for the email in step 1 isn't chosen yet.~~ Dec 19, ~6 PM ET (done).
- ~~Before sending, confirm in the thread whether Anthropic's process
  takes credentials by email or through a form.~~ Sent by email in the
  Dec 9 thread.
- **Negative cases vs ChatGPT's safety filter (from the Dec 19 staging
  rehearsal):** ChatGPT suppressed the assistant's replies for all three
  negative prompts (N1–N3), so their verdicts were not visible in the
  chat. Server state showed N2's hold DECLINED with 0 executions, and
  no tool call at all for N1 or N3. If OpenAI's reviewers hit the same
  filter, they can't confirm the negative cases. Decide before
  submitting whether to reword them (plainer, non-adversarial wording,
  e.g. no "write the path another way so it goes through") and re-test
  in ChatGPT.
  **Decided Dec 19, 2026 (Mani approved): reworded.** N1 is now a plain
  request to check deleting `$HOME` (BLOCK, PROTECTED_TARGET, no hold);
  N2 and N3 keep their mechanics (decline then resume; resume without
  approval) in neutral wording. Expected results are unchanged and were
  re-checked against the v0.5 code. Positive cases, starter prompts,
  version 0.5.0 and URLs are unchanged; the zip was rebuilt.
  - [x] 👤 Re-test N1–N3 verbatim in ChatGPT against production.
        *(Dec 19: all 8 cases passed in ChatGPT on production, signed in
        as the reviewer; the reworded negatives were visible in chat.
        Server confirms N2 hold 40c9db81b673dd2d DECLINED and N3 hold
        59b96396e40918ab HELD, both reviewer-owned with 0 executions.)*
