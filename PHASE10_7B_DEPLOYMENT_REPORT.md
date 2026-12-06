# Phase 10.7B — Deployment Report (`inspect-website` v17)

## Target
- **Project Ref:** `twrdubnndhgbqlaeeabl`
- **Function:** `inspect-website`
- **Previous Version:** `16`
- **Deployed Version:** `17`
- **`verify_jwt`:** `true` (preserved)

## Pre-Deployment Verification Results
- **v16 Backup Check (`backups/phase10_3/inspect-website-v16/`):** All 4 files verified unmodified with matching SHA-256 hashes.
- **Local Source Hashes:**
  - `supabase/functions/inspect-website/index.ts`: `58d799f72240c60cb05d5e0ddc8c9a7838d842b72b5cdd582dd2cd2726297e67`
  - `supabase/functions/_shared/cors.ts`: `d520dba1772d079d7342465fe301d9c2010e0c36b7e6d91efb967f1678b5bf6d`
  - `supabase/functions/_shared/detectionEngine.ts`: `f6e14f9ef5bd739ad56b8ace0360d5345c8e59b6feeb916aba935fc5d8447288`
  - `supabase/functions/_shared/geminiClient.ts`: `584929e128d605d167126eead6ad1c27c8b3c90ab0d32b5570596719b10887f8`
- **Node.js Regression Suites:** `32/32 passed, 0 failed, 0 skipped` (`542.9784ms`).
- **Python Regression Suites:** `16/16 passed, 0 failed, 0 skipped` (`0.221s`).
- **Dashboard Build:** `npm --prefix dashboard run build` passed (`tsc && vite build`, `143 modules transformed`, `1.89s`).

## Deployment Command
```powershell
npx supabase functions deploy inspect-website --remote=twrdubnndhgbqlaeeabl --use-api --yes
```
Uploaded only the 4 assets for `inspect-website`; no other Edge Functions, migrations, secrets, thresholds, or ML models were modified.
