# Phase 7.4: Brand Impersonation Root Cause

## Reported False Positive
- **URL:** `https://account.amazon.jobs`
- **Observed Alert:** `SCAMSHIELD · HIGH (65/100) — BRAND_IMPERSONATION: Brand 'Amazon' appears inside unofficial host [account.amazon.jobs]`

## Root Cause
1. **Missing Official Careers Domain (`amazon.jobs`):**
   - Both `extension/rules.js` (`BRANDS`, line 14) and `supabase/functions/_shared/detectionEngine.ts` (`TRUSTED_BRANDS`, line 50) listed Amazon's verified domains as `["amazon.com", "amazon.in", "amazon.co.uk", "amazon.de", "amazonaws.com"]`, omitting `amazon.jobs`.
   - Because `isOfficialHost("account.amazon.jobs", amazon)` returned `false`, `extension/rules.js` matched label `"amazon"` in `["account", "amazon", "jobs"]` (`parts.length > 2` → `HIGH` severity) and emitted `BRAND_IMPERSONATION`, while `detectionEngine.ts` matched `subdomainPart.includes("amazon")` and emitted `BRAND_SUBDOMAIN_DECEPTION`.
2. **Trailing Dot Normalization Gap:**
   - `url.hostname.toLowerCase()` in both files did not strip trailing dots (e.g., `account.amazon.jobs.`), which prevented exact/suffix domain matching on FQDN-style hostnames.
