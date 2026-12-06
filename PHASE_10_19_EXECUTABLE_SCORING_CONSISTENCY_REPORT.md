# Phase 10.19 — Executable Download Scoring Consistency Report

## 1. Root Cause
In `supabase/functions/inspect-website/index.ts`, `sections.behaviour` unconditionally emitted `EXECUTABLE_DOWNLOAD_LINK` (`severity: "high"`, `confidence: "85%"`) whenever `parsed.hasDownloadLink` (`/\.(?:exe|apk|msi|bat|scr)\b/i.test(html)`) matched anywhere in raw HTML, whereas `indicators` (which feeds `calculateDeterministicScore` → `risk_score`) only added `SUSPICIOUS_EXECUTABLE_DOWNLOAD` when fake-AV/coercion keywords, non-HTTPS, or `urlIntel` flags were present. Consequently, an HTTPS page referencing an executable link without fake-AV keywords (observed live on `https://new17.hdhub4u.cl/?utm=gs` in Phase 10.18) produced `risk_score: 0` and `verdict: "SAFE SIGNALS DETECTED"` alongside a `HIGH` severity finding.

## 2. Files Changed (Local Only)
- `supabase/functions/inspect-website/index.ts`
- `dashboard/src/components/WebsiteInspector.tsx`
- `tests/phase10_19_executable_scoring.test.js` (new 12-case regression test suite)

## 3. Unified Executable-Link Detection & Scoring Rationale
1. **Anchor & Download Attribute Extraction (`parseUntrustedHtml`):**
   - Extracts `<a href=...>` (and `download` attribute) URLs safely using `new URL(rawHref, finalUrl)`, filtering to `http:`/`https:`, deduplicating URLs, and checking `.exe`, `.apk`, `.msi`, `.bat`, `.scr` extensions without fetching or executing linked files.
   - Ordinary text mentioning filenames (e.g., `"Never run untrusted setup.exe files"`) no longer triggers executable-link findings unless paired with active fake-AV/remote-access coercion.
2. **Single Evidence Flow (`executableFinding` → `indicators` + `sections.behaviour`):**
   - **Coercion / HTTP / URL-risk / Threat-Intel + Executable Link:** `SUSPICIOUS_EXECUTABLE_DOWNLOAD`, `severity: "high"` (`confidence: 0.88`, `score >= 70` → `HIGH RISK` / `CRITICAL RISK`).
   - **External-Host Executable Link (uncorroborated):** `EXTERNAL_EXECUTABLE_DOWNLOAD_LINK`, `severity: "medium"` (`confidence: 0.78`, `score = 30` → `LOW RISK`).
   - **Same-Origin HTTPS Executable Link (uncorroborated):** `EXECUTABLE_DOWNLOAD_LINK`, `severity: "medium"` (`confidence: 0.70`, `score = 30` → `LOW RISK`, cautious wording without labeling it malware).
   - **No Executable Link:** No finding and `0` risk contribution.
   - Guarantees a `HIGH` severity finding can **never** coexist with `risk_score: 0` and `SAFE SIGNALS DETECTED`.
3. **Threat-Intelligence Completeness (Phase 10.17 + 10.19):**
   - `threat_intel_status` supports `"checked_no_match"`, `"matched_threat"`, `"unavailable"`, and `"not_checked"`; `"unavailable"` and `"not_checked"` gate low-risk results to `UNVERIFIED_INCOMPLETE`.

## 4. Before / After Comparison (Phase 10.18 Target Behavior)
- **Before (Hosted v18 on `https://new17.hdhub4u.cl/?utm=gs`):** `sections.behaviour` reported `EXECUTABLE_DOWNLOAD_LINK` (`severity: "high"`), while `risk_score` was `0` and `verdict` was `"SAFE SIGNALS DETECTED"`, and UI showed `Static URL and threat-intelligence checks: Not confirmed`.
- **After (Local Phase 10.19 Logic):** If an actual `<a href=...>` executable link is present without coercion, `executableFinding` emits `medium` (`30/100`, `LOW RISK`) in both `indicators` and `sections.behaviour`; if no actual `<a>` executable link is present (only filename text without coercion), no `EXECUTABLE_DOWNLOAD_LINK` finding is emitted (`0/100`); and `threat_intel_status` reports `"checked_no_match"` (`No known threat match`) or `"unavailable"` (`UNVERIFIED_INCOMPLETE`).

## 5. Verification Results
- **Node.js Suites (13 files including `tests/phase10_19_executable_scoring.test.js`):** **51/51 passed, 0 failed, 0 skipped** (`694.2983ms`).
- **Python Suites (5 files):** **16/16 passed, 0 failed, 0 skipped** (`0.530s`).
- **Dashboard Build (`npm --prefix dashboard run build`):** Passed (`tsc && vite build`, `143 modules transformed`, `2.83s`).
- **`git diff --check`:** Passed (exit code `0`).
- **Live Browser (`http://localhost:5173/`, `https://example.com`):** `0` console errors, `0` failed requests (`0/36`). *(Note: live cloud requests still hit hosted v18 until deployed.)*
- **Hosted v18 Integrity:** Confirmed unchanged via `npx supabase functions list --remote=twrdubnndhgbqlaeeabl` (`version: 18`, `ACTIVE`, `verify_jwt: true`, `ezbr_sha256: 28123c182c81b6cfe68bad2b3e70ca31bf4af086b79ec4cb5ff2894122e3076e`).

## 6. Remaining Limitations
- Backend Phase 10.17 + 10.19 changes are local-only until explicitly approved for deployment.
- `tests/phase10_19_executable_scoring.test.js` validates extracted Node.js runtime replicas + source assertions rather than executing Deno directly.

## Final Status
`LOCAL_FIX_VALIDATED`
