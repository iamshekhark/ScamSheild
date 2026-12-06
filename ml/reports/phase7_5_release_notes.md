# ScamShield Phase 7.5 Controlled Release Notes (Extension v2.0.0 & Edge Functions)

## Scope
Deterministic false-rejection-rate (FRR) and brand-impersonation fixes only:
- `extension/rules.js`
- `supabase/functions/_shared/detectionEngine.ts` (bundled into `analyze-scam`, `inspect-website`, `scan-email`)

## Included Fixes
1. Added verified official domain suffixes (`amazon.jobs`, `paytm.in`, `irctc.co.in`, `indianrail.gov.in`, `razorpay.com`, `rzp.io`, `indiapost.gov.in`, `mozilla.org`, `support.mozilla.org`, `mit.edu`, `ocw.mit.edu`, `f-droid.org`, `linkedin.com`, `licdn.com`) with trailing-dot normalization and IPv4/IPv6 exclusions.
2. Added full-domain subdomain deception detection (`rzp.io.attacker-verify.xyz`) in `extension/rules.js`.
3. Added email OTP negation (`"never share your OTP"`) and official-sender urgency context in `analyzeEmail`.
4. Required suspicious link context before flagging bare `"enter otp"` in `analyzeText` / `detectionEngine.ts`.
5. Added courier fee negation (`"no extra fee"`, `"released from customs"`) and payment OTP reverse-collect coverage.
6. Added evidence deduplication in `extension/rules.js` `calculateRisk`.

## Out of Scope (Unchanged)
- Shadow ML models remain `production_active: false`.
- Production thresholds, payment verification, and human ground-truth labels are unchanged.
- No database migrations required for this release.
