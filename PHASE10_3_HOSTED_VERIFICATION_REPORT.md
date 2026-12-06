# Phase 10.3 — Hosted Verification Report

## 1. Hosted Function Metadata (`twrdubnndhgbqlaeeabl`)
Retrieved via `npx supabase functions list --remote=twrdubnndhgbqlaeeabl` after deployment:
- **Slug / Name:** `inspect-website`
- **Function ID:** `222fdf5b-db77-4e6d-8fd5-544ae1eb7efa`
- **Status:** `ACTIVE`
- **Version:** `16` (incremented from `15`)
- **Updated At:** `1796455396385`
- **Verify JWT:** `true` (preserved)
- **Import Map:** `false`
- **Hosted `ezbr_sha256`:** `48c02d41690c44010107254644f53e994946443e9ea109c4dbb6ccb4d5f0b3b1`

## 2. Hosted Source Integrity Verification
Downloaded the newly deployed v16 source into a temporary directory and compared SHA-256 hashes against local files:
- `inspect-website/index.ts`: `7d503f0119de7bbef44ae5b8b67ca1b1d3abda73acfaf663f5f1f708985bc885` — **EXACT MATCH**
- `_shared/cors.ts`: `d520dba1772d079d7342465fe301d9c2010e0c36b7e6d91efb967f1678b5bf6d` — **EXACT MATCH**
- `_shared/detectionEngine.ts`: `f6e14f9ef5bd739ad56b8ace0360d5345c8e59b6feeb916aba935fc5d8447288` — **EXACT MATCH**
- `_shared/geminiClient.ts`: `584929e128d605d167126eead6ad1c27c8b3c90ab0d32b5570596719b10887f8` — **EXACT MATCH**

Temporary verification download directory was removed after hashing; `backups/phase10_3/inspect-website-v15/` remains intact.

## 3. Unrelated Functions Verification
All other Edge Functions on `twrdubnndhgbqlaeeabl` retained their prior versions, `updated_at` timestamps, and `ezbr_sha256` hashes.
