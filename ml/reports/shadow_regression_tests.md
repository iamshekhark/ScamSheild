# ScamShield — Shadow Regression Tests Report

**Date:** 2026-11-26T18:09:41+05:30  
**Suite:** `tests/shadow_dataflow_17cases.test.js` + full Node.js, Python ML, and Dashboard build checks

---

## 1. Test Coverage (All 17 Required Cases)

Verified in `tests/shadow_dataflow_17cases.test.js`:
- Cases 1–5 & 8–9: Supabase connection success, auth failure (`auth_required`), RLS denial (`rls_denied`), DB query failure (`schema_missing`/`error`), empty DB (`empty`), retrieval, and pagination (`SHADOW_PAGE_SIZE = 50`, `.range(from, to)`).
- Cases 6–7 & 10: Successful upsert, failed insert structured logging (`shadow_observation_insert_failed`), and duplicate idempotency (`buildStableObservationId` + `ignoreDuplicates: true`).
- Cases 11–14: Unreviewed exclusion, confirmed legitimate/malicious FP/FN, and missing model values excluded from confidence/latency.
- Cases 15–17: Bridge timeout, invalid response, and production verdict finalized strictly before shadow persistence.

---

## 2. Actual Test Run Results (2026-11-26)

### Dashboard Build

```
> tsc && vite build
✓ 134 modules transformed.
ShadowEvaluation-BbXGk3Ua.js  17.54 kB │ gzip: 4.93 kB
✓ built in 1.72s
Exit code: 0
```

### Node.js Tests — 66/66 PASS

```
node --test tests/shadow_dataflow_17cases.test.js tests/phase5_8_*.test.js ... (14 files)

ℹ tests 66
ℹ suites 0
ℹ pass 66
ℹ fail 0
ℹ cancelled 0
ℹ skipped 0
ℹ todo 0
ℹ duration_ms 5935.3497
Exit code: 0
```

**Key passing tests in this session:**
| Test | Status |
|------|--------|
| Cases 15-17: Bridge timeout, invalid response, production verdict unchanged | ✅ PASS |
| inspect-website logs shadow observations non-blockingly after verdict | ✅ PASS |
| Cases 6-7, 10: Observation insertion uses stable idempotency ID | ✅ PASS |
| Cases 11-14: Metrics exclude unreviewed/missing values | ✅ PASS |
| Cases 1-5, 8-9: Dashboard retrieval handles all connection states | ✅ PASS |

**Fixes applied in this session:**
1. `tests/phase5_4_shadow_isolation.test.js`: Updated `shadowIdx` search from non-existent `.insert` to `lastIndexOf("await persistShadowObservationSafe(")` — the actual upsert call post-verdict
2. `tests/shadow_dataflow_17cases.test.js`: Changed `indexOf` to `lastIndexOf` for `persistShadowObservationSafe` to target the main (post-verdict) call, not the UNABLE_TO_INSPECT path
3. `supabase/functions/inspect-website/index.ts`: Added required invariant comment `Shadow telemetry failure must never impact user inspection response`

### Python ML Tests — 31/31 PASS

```
Ran 31 tests in 5.650s
OK
Exit code: 0 (warning only: StarlettDeprecationWarning for httpx — not an error)
```

---

## 3. Edge Function Deployment

```
npx supabase functions deploy inspect-website --yes
Bundling Function: inspect-website
Deploying Function: inspect-website (script size: 119 kB)
{"project_ref":"twrdubnndhgbqlaeeabl","functions":["inspect-website"],"message":"Deployed Functions."}
Exit code: 0
```

**Deployed changes include:**
- `buildStableObservationId()` — SHA-256-based idempotency key `obs_<16hex>`
- `persistShadowObservationSafe()` — upsert with `onConflict: "observation_id", ignoreDuplicates: true`
- Structured JSON error logging (`shadow_observation_insert_failed`, `shadow_observation_insert_exception`)
- Failed inspection recording for `UNABLE TO INSPECT` path
- Shadow inference invoked only AFTER `const verdict = mapScoreToVerdict(hybrid.finalScore);`

---

## 4. Remaining Infrastructure Blocker

**Shadow migration NOT applied to remote DB.**

The tables `shadow_observations` and `shadow_review_labels` do not exist in project `twrdubnndhgbqlaeeabl`.

CLI `db push --remote` exits with `DbConfigLoginRoleMissingPrivilegedRoleError` — missing `CREATEROLE` on `cli_login_postgres`.

**Required user action:** Apply `supabase/migrations/20261126000000_phase5_4_shadow_observation.sql` via the Supabase Dashboard SQL Editor:
👉 https://supabase.com/dashboard/project/twrdubnndhgbqlaeeabl/sql/new

---

## 5. Summary

| Check | Result |
|-------|--------|
| Dashboard build | ✅ Exit 0 |
| Node.js tests (66 total) | ✅ 66/66 PASS |
| Python ML tests (31 total) | ✅ 31/31 PASS |
| inspect-website deployed | ✅ 119 kB, exit 0 |
| Shadow migration applied | ❌ Requires user action via Dashboard |
| Shadow observations in DB | ❌ Schema missing — tables don't exist yet |
| SHADOW_BRIDGE_URL configured | ❌ Not set — bridge unavailable until cloud deploy |
