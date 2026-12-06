# ScamShield Phase 5.2 — Live Website Inspection Report

**Date:** 2026-11-26  
**Target Endpoint:** `supabase/functions/inspect-website/index.ts`  
**Test Harness:** `tests/phase5_2_inspection_matrix.test.js`

---

## 1. Execution Environment & Honest Coverage Disclosure

- **Performed Checks (Controlled Local Execution):**
  - Executed `analyzeUrlIntelligence`, `parseUntrustedHtml`, `analyzeTextAndEmailIntelligence`, `calculateDeterministicScore`, and `combineHybridScore` against a 20-case realistic HTML+DOM matrix (`12` legitimate portals, `8` malicious sites) in `tests/phase5_2_inspection_matrix.test.js`.
  - Executed a live local `http.createServer` test on `127.0.0.1` verifying `readBodyWithCap` (`512 KB` truncation on a `700 KB` stream) and malformed HTML script stripping.
  - Verified `isPrivateOrReservedTargetHost` and `parseNonstandardIpv4ToUint32` in `tests/website_inspector_security.test.js`.
- **Unavailable Checks (Not Fabricated):**
  - **External public internet live fetches** (e.g., live `https://www.amazon.in/`, `https://www.irctc.co.in/`) and live Supabase/Deno Edge Runtime execution (`deno` is not installed and outbound network is blocked in the sandbox) were **not** executed. Live `threat_intelligence` DB lookups and `callGeminiAnalysis` were not invoked (`allowAi=false` / `null` fallback).

---

## 2. DOM, Form, Payment & Script Extraction Coverage

| Capability in `inspect-website/index.ts` | Status | Notes |
|---|---|---|
| `<title>` & `<script>`/`<style>` stripping | Verified | Strips `<script>`/`<style>` tags before text analysis (`parseUntrustedHtml`). |
| Form destination (`<form action=...>`) | Verified | Detects cross-registrable-domain `externalFormHosts` and adds `EXTERNAL_CREDENTIAL_FORM` (`critical`, `0.95`). |
| Password / OTP / Card input detection | Verified | Detects `type="password"` inputs and OTP/CVV/card keywords in stripped text. |
| UPI ID extraction | Verified | Regex extracts `@okhdfcbank`, `@ybl`, `@paytm`, `@upi`, etc. into Section D (`payment`). |
| Executable download & popup detection | Gap Found | `hasDownloadLink` and `hasPopupScript` populate Section `behaviour`, but do **not** add indicators to `calculateDeterministicScore`, causing `Malicious APK Download` to score `30`. |
| QR image decoding from live page `<img>` | Unavailable | `inspect-website` extracts text UPI IDs only; it does not fetch or decode `<img>` QR codes (handled separately by OCR scanner). |
