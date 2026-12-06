# Phase 10.7B — Hosted Verification Report (`inspect-website` v17)

## 1. Hosted Metadata (`twrdubnndhgbqlaeeabl`)
Retrieved via `npx supabase functions list --remote=twrdubnndhgbqlaeeabl`:
- **Function ID:** `222fdf5b-db77-4e6d-8fd5-544ae1eb7efa`
- **Slug:** `inspect-website`
- **Status:** `ACTIVE`
- **Version:** `17`
- **Updated At:** `1796456670787`
- **Verify JWT:** `true`
- **Import Map:** `false`
- **Hosted `ezbr_sha256`:** `10fecc1da1a047243f803dd50a5ee175b7cf4d974c8ecf438205f5100905be3c`

## 2. Hosted Source Integrity
Downloaded hosted v17 source and verified SHA-256 checksums match local files bit-for-bit:
- `inspect-website/index.ts`: `58d799f72240c60cb05d5e0ddc8c9a7838d842b72b5cdd582dd2cd2726297e67` — **MATCH**
- `_shared/cors.ts`: `d520dba1772d079d7342465fe301d9c2010e0c36b7e6d91efb967f1678b5bf6d` — **MATCH**
- `_shared/detectionEngine.ts`: `f6e14f9ef5bd739ad56b8ace0360d5345c8e59b6feeb916aba935fc5d8447288` — **MATCH**
- `_shared/geminiClient.ts`: `584929e128d605d167126eead6ad1c27c8b3c90ab0d32b5570596719b10887f8` — **MATCH**

## 3. Live Gateway & CORS Checks
- **`OPTIONS` (`Origin: http://localhost:5173`):** `204`, `Access-Control-Allow-Origin: http://localhost:5173`, `Vary: Accept-Encoding, Origin`.
- **`OPTIONS` (`Origin: https://evil.example`):** `403`, `Access-Control-Allow-Origin` absent (`null`).
- **Unauthenticated `POST` (`Origin: http://localhost:5173`):** `401` (`verify_jwt: true` enforced).

## 4. Authenticated Live Smoke Tests
- **Status:** **PENDING** (no authenticated user session/JWT available in-session; not fabricated).
