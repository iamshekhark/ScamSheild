# ScamShield — Supabase Security Preflight

1. **No Service-Role Keys or Provider Secrets in Frontend (`dashboard/src/`, `extension/*.js`):**
   - `Select-String` for `SERVICE_ROLE`, `service_role`, `SUPABASE_SECRET`, `RESEND_API_KEY`, `GEMINI_API_KEY` returned **0 matches**.
2. **RLS & Column-Level Protection:**
   - `20261202000000_phase8_extension_sync.sql` enables RLS on all 4 tables (`auth.uid() = user_id`) and executes `REVOKE SELECT (token_hash) ON public.extension_devices FROM authenticated, anon`.
   - `20261126000000_phase5_4_shadow_observation.sql` restricts `shadow_observations` writes to `service_role`.
   - `20261127000000_phase7_1_shadow_ai_reviews.sql` isolates AI advisory reviews from human `shadow_review_labels`.
3. **Edge Function Auth & Rate Limiting:**
   - `generate-insights`, `verify-payment-verification`, and `extension-sync` require authenticated JWT (`auth.getUser`) or hashed scoped device token (`extension-sync`), with per-user rate limiting in `verify-payment-verification` (20 req/min).
4. **CORS (`_shared/cors.ts`):**
   - `handleCors` enforces `isAllowedOrigin` on preflight `OPTIONS` (`403` for disallowed origins) and allows `ALLOWED_ORIGINS` env + `localhost`/`127.0.0.1` + `chrome-extension://`.
   - *Note:* `inspect-website`, `generate-insights`, and `verify-payment-verification` still return wildcard `corsHeaders` (`Access-Control-Allow-Origin: *`) on `POST` responses; consider aligning to `corsFor(req)` if strict origin restriction is required.
5. **Phase 9 ML Isolation Verified:**
   - `ml/artifacts/registry.json` has `active_version: null` and `production_active: false` across all 5 tasks (`email`, `url`, `ocr`, `message`, `website_content`).
   - `Select-String` across `supabase/functions/**/*.ts` returned **0** references to `phase9`, `v3.0.0`, `v3.1.0`, `v3.2.0`, or `scamshield-intelligence`.
