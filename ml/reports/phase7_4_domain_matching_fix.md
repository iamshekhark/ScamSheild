# Phase 7.4: Domain Matching Fix & Verified Brand Registry

## Changes Implemented
1. **Verified Brand Domain Registry (`extension/rules.js`, `supabase/functions/_shared/detectionEngine.ts`):**
   - Added `"amazon.jobs"` to Amazon's verified domains and `"linkedin.com"` / `"licdn.com"` for LinkedIn.
   - Exposed `VERIFIED_BRAND_REGISTRY` with structured provenance (`verification_source: "official_domain_registry"`, `verification_status: "verified"`).
2. **Strict Hostname Normalization & Hierarchy Matching:**
   - Added `normalizeHost` / `normalizeHostname` (`.toLowerCase().trim().replace(/\.+$/, "")`).
   - Added IPv4/IPv6 guards inside `isOfficialHost` / `isOfficialBrandHost` so IP hosts are never treated as official brand domains.
   - Exact/parent-suffix matching (`clean === d || clean.endsWith("." + d)`) accepts `amazon.jobs`, `www.amazon.jobs`, `account.amazon.jobs`, and `passport.amazon.jobs`, while rejecting `amazon.jobs.example.com`, `amazon-login.example.com`, `amaz0n.jobs.example.com`, `amazon-careers.example.org`, and `amazon.jobs.security-example.com`.
3. **Preserved Unrelated Risk Signals:**
   - Verified subdomains still retain unrelated findings (e.g., `http://account.amazon.jobs/verify-kyc` keeps `URL_SECURITY` and `SUSPICIOUS_KEYWORD` while suppressing only `BRAND_IMPERSONATION`).

## Before vs. After (Observed)
| Case | Before | After |
| :--- | :--- | :--- |
| `https://account.amazon.jobs` | `HIGH` (`65/100`, `BRAND_IMPERSONATION`) | `SAFE` (`0/100`, no `BRAND_IMPERSONATION`, `isOfficial: true`) |
| `https://amazon.jobs` / `www.amazon.jobs` / `passport.amazon.jobs` | `BRAND_IMPERSONATION` | `0/100` (`SAFE`, `isOfficial: true`) |
| `https://amazon.jobs.example.com` | `BRAND_IMPERSONATION` (`>= 40`) | `BRAND_IMPERSONATION` (`>= 40`, `isOfficial: false`) |
| `http://account.amazon.jobs/verify-kyc` | `BRAND_IMPERSONATION` + `URL_SECURITY` + `SUSPICIOUS_KEYWORD` | `URL_SECURITY` + `SUSPICIOUS_KEYWORD` (`BRAND_IMPERSONATION` suppressed) |
