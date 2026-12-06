# Phase 10.11 — Deployment Readiness Assessment

## Readiness Summary
- **Hosted Baseline:** `inspect-website` v17 (`ACTIVE`, `verify_jwt: true`) on `twrdubnndhgbqlaeeabl`; exact v17 source can be backed up via `supabase functions download` prior to deploying v18 (in addition to existing v15 and v16 backups in `backups/phase10_3/`).
- **Local Verification:** All 36 Node.js tests, 16 Python tests, `npm --prefix dashboard run build` (`143` modules), and `git diff --check` passed.
- **CORS Readiness:** `http://localhost:5173` is allowed by default `cors.ts` for local dashboard development; `ALLOWED_ORIGINS` must be configured in hosted secrets if a non-localhost production dashboard is later introduced.

## Deployment Recommendation
**Approve deployment of `inspect-website` (v18) to `twrdubnndhgbqlaeeabl` for localhost dashboard testing**, subject to:
1. Backing up hosted v17 into `backups/phase10_3/inspect-website-v17/` before deploying v18.
2. Preserving `verify_jwt: true` (`--remote=twrdubnndhgbqlaeeabl --use-api --yes`, never `--no-verify-jwt`).
3. Re-running the authenticated `https://example.com` smoke test at `http://localhost:5173/` after deployment to confirm it now renders `UNVERIFIED_INCOMPLETE` (amber `#f59e0b`) rather than green `SAFE SIGNALS DETECTED`.

*No deployment or file modifications were performed in this phase.*
