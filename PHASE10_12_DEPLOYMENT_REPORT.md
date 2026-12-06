# Phase 10.12 — Deployment Report (`inspect-website` v18)

## Deployment Target & Scope
- **Supabase Project:** `twrdubnndhgbqlaeeabl`
- **Function Deployed:** `inspect-website` only
- **Previous Version:** `17`
- **New Hosted Version:** `18` (`status: ACTIVE`, `verify_jwt: true`, `updated_at: 1796458141028`, `ezbr_sha256: 28123c182c81b6cfe68bad2b3e70ca31bf4af086b79ec4cb5ff2894122e3076e`)
- **Explicit List of Changes Made:**
  - Deployed `supabase/functions/inspect-website/index.ts` (Phase 10.5 + 10.5B + 10.10) and its `_shared/` dependencies (`cors.ts`, `detectionEngine.ts`, `geminiClient.ts`).
  - Preserved hosted v17 backup at `backups/phase10_3/inspect-website-v17/`.
  - **No** database migrations, secrets, thresholds, ML models, auth settings, or unrelated Edge Functions were modified.

## Pre-Deployment Verification
- **Node.js Regression Suite:** `38/38 passed, 0 failed, 0 skipped` (`587.0385ms`).
- **Dashboard Production Build:** `npm --prefix dashboard run build` passed (`tsc && vite build`, `143 modules transformed`, `1.91s`).
- **`git diff --check`:** Passed (exit code `0`).

## Version 17 Backup (`backups/phase10_3/inspect-website-v17/`)
- `supabase/functions/inspect-website/index.ts`: `58d799f72240c60cb05d5e0ddc8c9a7838d842b72b5cdd582dd2cd2726297e67`
- `supabase/functions/_shared/cors.ts`: `d520dba1772d079d7342465fe301d9c2010e0c36b7e6d91efb967f1678b5bf6d`
- `supabase/functions/_shared/detectionEngine.ts`: `f6e14f9ef5bd739ad56b8ace0360d5345c8e59b6feeb916aba935fc5d8447288`
- `supabase/functions/_shared/geminiClient.ts`: `584929e128d605d167126eead6ad1c27c8b3c90ab0d32b5570596719b10887f8`

## Hosted v18 Source Verification
Downloaded hosted v18 source and verified exact SHA-256 match with local files:
- `inspect-website/index.ts`: `590bd43a84aa691eeb7029ba97214ca6bc5c57ef8b24637f76c583f7522795c7` — **MATCH**
- `_shared/cors.ts`: `d520dba1772d079d7342465fe301d9c2010e0c36b7e6d91efb967f1678b5bf6d` — **MATCH**
- `_shared/detectionEngine.ts`: `f6e14f9ef5bd739ad56b8ace0360d5345c8e59b6feeb916aba935fc5d8447288` — **MATCH**
- `_shared/geminiClient.ts`: `584929e128d605d167126eead6ad1c27c8b3c90ab0d32b5570596719b10887f8` — **MATCH**

## Final Status
`DEPLOYED_AND_SMOKE_TESTED`
