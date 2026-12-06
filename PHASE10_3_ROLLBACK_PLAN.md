# Phase 10.3 — Rollback Plan (`inspect-website`)

## 1. Current Deployed Baseline
- **Project Ref:** `twrdubnndhgbqlaeeabl`
- **Function:** `inspect-website` (`id: 222fdf5b-db77-4e6d-8fd5-544ae1eb7efa`)
- **Current Hosted Version:** `15` (`status: ACTIVE`, `verify_jwt: true`)
- **Current Hosted `ezbr_sha256`:** `78c32260de97d4dc3094522f699fe682799b9df5e98f99dd3c052e4f389fa152`

## 2. Previous Source Availability
- Prior local staged/baseline source is preserved in Git (`supabase/functions/inspect-website/index.ts` in the Git index/HEAD prior to Phase 10.1 working-tree modifications).
- **Pre-deploy Recommendation:** Before running `supabase functions deploy inspect-website`, commit or tag the current Phase 10.1/10.2 state (or save a copy of the pre-Phase-10.1 `index.ts`) so both v15-equivalent source and v16 source are cleanly addressable by Git SHA.

## 3. Exact Rollback Method
1. Restore `supabase/functions/inspect-website/index.ts` to the pre-Phase-10.1 commit/index version (e.g., `git checkout HEAD -- supabase/functions/inspect-website/index.ts` if v15 matches HEAD, or restore from the pre-deploy backup/commit).
2. Re-deploy the restored function with JWT verification preserved:
   ```powershell
   npx supabase functions deploy inspect-website --project-ref twrdubnndhgbqlaeeabl
   ```
3. Confirm via `npx supabase functions list --project-ref twrdubnndhgbqlaeeabl` that `inspect-website` is `ACTIVE`, `version` incremented cleanly, and `verify_jwt` remains `true`.

## 4. Verification Steps After Rollback
1. Invoke `inspect-website` with a valid user JWT against a known legitimate site (e.g., `https://example.com`) and verify HTTP `200` JSON response.
2. Verify `WebsiteInspector` in the dashboard renders the result without runtime/parse errors.
3. Verify unauthenticated requests still return HTTP `401`.

## 5. Rollback Trigger Conditions
Trigger immediate rollback if any of the following occur after deployment:
- Spike in HTTP `5xx` or uncaught Edge Function runtime exceptions in Supabase function logs.
- Legitimate, fully-rendered public websites unexpectedly failing DNS resolution or returning `UNABLE TO INSPECT` / `UNVERIFIED_INCOMPLETE` at elevated rates.
- Dashboard `WebsiteInspector` fails to parse responses or throws UI errors.
- Authentication (`401`) or CORS preflight (`OPTIONS`) regressions.
