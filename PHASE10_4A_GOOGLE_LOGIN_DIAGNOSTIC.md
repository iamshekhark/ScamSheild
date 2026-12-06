# Phase 10.4A — Google Sign-in Inspection Diagnostic

## Target & Observed Result
- **Target:** `https://accounts.google.com/v3/signin/identifier?...` (entered via `accounts.google.com` sign-in flow)
- **Displayed Result:** `accounts.google.com`, Risk score `0/100`, Verdict `SAFE SIGNALS DETECTED`, Inspection completeness `COMPLETE`, Login and Form Analysis `0` findings, Website Content Analysis `0` findings, 2 redirects on `accounts.google.com`, AI `AI_UNAVAILABLE_FALLBACK`.

## Exact Code Path Traced (`supabase/functions/inspect-website/index.ts`)
1. `serve()` → `safeFetchWithRedirects(rawUrl)` (lines 209–289) with `MAX_REDIRECTS = 5`, `FETCH_TIMEOUT_MS = 8000`, `redirect: "manual"`, `credentials: "omit"`.
2. `readBodyWithCap(res, MAX_BODY_BYTES)` (lines 176–207) with **`MAX_BODY_BYTES = 512 * 1024` (`524,288` bytes)**.
3. `parseUntrustedHtml(fetched.html, fetched.finalUrl)` (lines 292–365).
4. `analyzeUrlIntelligence` + `analyzeTextAndEmailIntelligence` + `threat_intelligence` lookup (both `urlIntel.normalizedDomain` and `finalDomain`).
5. `calculateDeterministicScore` → `callGeminiAnalysis` → `combineHybridScore`.
6. `assessInspectionCompleteness(...)` (lines 379–514) → `mapScoreToVerdict(hybrid.finalScore)` (lines 516–522).

## Read-Only Reproduction Findings
Using the same `User-Agent` (`ScamShield-Website-Inspector/1.0 (ReadOnly; +https://scamshield.local)`) and `Accept` header against `https://accounts.google.com/` (without submitting credentials or storing raw HTML):
1. **Redirects:** Followed 2 `302` redirects on `accounts.google.com`:
   - `302` → `accounts.google.com/ServiceLogin`
   - `302` → `accounts.google.com/v3/signin/identifier?...` (`HTTP 200`)
2. **Full Server Response Size vs. `MAX_BODY_BYTES`:**
   - Full server-returned HTML length: **`948,723` bytes** (~926 KB).
   - `readBodyWithCap(res, 524288)` **truncated the response at `524,288` bytes** (512 KB) and cancelled the stream.
3. **Why Login and Form Analysis Returned 0 Findings:**
   - In the full `948,723`-byte HTML, `<form` begins at byte index **`772,756`** and `<input type="password">` is at byte index **`773,931`**.
   - Within the first `524,288` bytes actually read by `readBodyWithCap`:
     - `<form` present: **`false`**
     - `<input` present: **`false`**
     - `<input type="password">` present: **`false`**
   - Therefore `parseUntrustedHtml` returned `hasPasswordInput = false`, `hasOtpInput = false`, `hasCardInput = false`, `externalFormHosts = []`, and `sections.login_forms` (lines 953–967) evaluated to `[]` (0 findings).
4. **Single Behaviour Analysis Finding:**
   - `sections.behaviour` (lines 977–988) emitted `HTTP_REDIRECT_CHAIN` (`source: "isolated_http_fetcher"`, `confidence: "100%"`, `severity: "info"`, `"Inspected URL redirected 2 time(s)."`).
5. **AI Unavailability & Brand Handling:**
   - AI unavailability produced `AI_UNAVAILABLE_FALLBACK` (`severity: "info"`) in `sections.ai_analysis` without altering `risk_score` (`0`) or verdict.
   - `threat_intelligence` checked both initial and final domains (`accounts.google.com`), and `note` explicitly states `"SAFE SIGNALS DETECTED does not guarantee a website is harmless."`
