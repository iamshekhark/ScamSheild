# ScamShield Phase 10.1 — DNS & Redirect Threat-Intel Fix Report

## 1. P1.1 — Fail-Closed DNS Resolution (`supabase/functions/inspect-website/index.ts`)
- Updated `assertSafeTarget` so non-`"Blocked DNS"` errors from `resolveAndValidateDns(host)` are no longer silently swallowed; unexpected DNS errors or empty IP results fail closed with controlled messages (`"DNS resolution failed for target host; inspection failed closed without exposing internal details."` / `"DNS resolution returned no routable addresses; inspection failed closed."`).
- All existing IPv4, IPv6, non-standard IP, private CIDR, metadata, and DNS-rebinding protections remain intact.

## 2. P1.2 — Redirect Destination Threat Intelligence (`supabase/functions/inspect-website/index.ts`)
- Queries `threat_intelligence` for both `urlIntel.normalizedDomain` (initial URL) and `finalDomain` (`getRegistrableDomain(new URL(fetched.finalUrl).hostname)`), deduplicated via `Set`.
- Preserves initial vs redirect-destination evidence separately (`Initial target (...) matched verified threat intelligence` vs `Redirect destination (...) matched verified threat intelligence`) without querying blocked internal destinations.

## 3. P1.3 — `tests/phase5_10_verification.test.js:54`
- Updated the outdated `/Unavailable \(Fallback\)/` UI regex to match the current transparent no-fallback `WebsiteInspector.tsx` UI (`Analysis performed using deterministic security rules`, `Model Confidence`, `Inspection Completeness`, `Verification`).
