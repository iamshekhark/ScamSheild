# Phase 7.5: Production Deployment & Verification Report

## Final Status
**DEPLOYED — POST-DEPLOYMENT VERIFICATION PASSED**

## Deployed Functions (`twrdubnndhgbqlaeeabl` · production)
Verified via `npx supabase functions list --project-ref twrdubnndhgbqlaeeabl`:
- `analyze-scam`: `ACTIVE`, `version: 20`
- `inspect-website`: `ACTIVE`, `version: 14` (`verify_jwt: true`)
- `scan-email`: `ACTIVE`, `version: 20`

Each function bundled `supabase/functions/_shared/detectionEngine.ts` with Phase 7.5 deterministic FRR fixes.

## Post-Deployment Smoke Tests
1. **CORS & Auth/Validation Guards:**
   - `analyze-scam`: `OPTIONS=204`, empty `POST=400`, `latency_ms=1857`
   - `inspect-website`: `OPTIONS=204`, unauthenticated `POST=401`, `latency_ms=1418`
   - `scan-email`: `OPTIONS=204`, empty `POST=400`, `latency_ms=1539`
2. **Live `analyze-scam` Functional Verification:**
   - `https://account.amazon.jobs/en/login` → **HTTP 200**, `risk_score: 0`, `classification: "safe"`
   - `https://amazon.jobs.example.com/login` → **HTTP 200**, `risk_score: 90`, `classification: "critical"`

## Unchanged & Next Local Step
- Shadow ML models remain `production_active: false`.
- Production thresholds, payment verification, and human ground-truth labels remain unchanged.
- Chrome extension (`extension/manifest.json` `v2.0.0`) was not published to Chrome Web Store; reload unpacked `extension/` in `chrome://extensions` for local browser use.
