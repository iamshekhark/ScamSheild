# Phase 10.8 — Oversized HTML Regression Test Report

## Status
**BLOCKED FOR HOSTED LIVE EXECUTION** (Verified on controlled local fixture server only; **not** executed against hosted `inspect-website` v17).

## 1. Controlled Local Fixture Server Verification
Served a controlled synthetic HTML fixture from an isolated local HTTP server (`127.0.0.1` ephemeral port):
- **HTTP Status:** `200` (`Content-Type: text/html`)
- **Total Response Size:** `773,497` bytes (> 512 KB / `524,288`-byte `MAX_BODY_BYTES` cap)
- **`<form` Byte Offset:** `773,388` (> `772,756`)
- **`type=password` Byte Offset:** `773,454` (> `524,288`)

In local unit/regression verification (`tests/phase10_5_completeness_and_truncation.test.js`, passed in Phase 10.7B), the extracted `readBodyWithCapWithStatus` + `assessInspectionCompleteness` + verdict gate logic produced:
- `response_truncated = true`
- `response_fetch_complete = false`
- `static_html_analysis_complete = false`
- `dynamic_content_inspected = false`
- `state = "partial"` (not `"complete"`)
- `risk_score = 0` (unmodified)
- `verdict = "UNVERIFIED_INCOMPLETE"` (never `"SAFE SIGNALS DETECTED"`)

> **Important:** Local fixture verification is **not** proof of hosted live behavior.

## 2. Why Hosted `inspect-website` v17 Could Not Inspect the Local Fixture
1. **Network Isolation & SSRF Protection:** Hosted `inspect-website` v17 runs on Supabase cloud (`twrdubnndhgbqlaeeabl`) and cannot reach a local `127.0.0.1` server. Moreover, `assertSafeTarget` / `isPrivateOrReservedTargetHost` in `inspect-website` intentionally blocks loopback/private addresses (`Blocked SSRF target: private or reserved host`). Per Phase 10.8 rules, SSRF protection was **not** weakened.
2. **Authentication Session Blocker:** `http://localhost:5173` currently has no active authenticated user session (`BLOCKED_AUTH_SESSION`), so authenticated UI submission could not be performed.

## 3. Requirements to Run This Test Against Hosted v17
1. Sign in manually at `http://localhost:5173` with an existing authorized account.
2. Host the >512 KB synthetic HTML fixture (`formOffset > 772,756`) on an authorized, publicly routable HTTPS endpoint (not `127.0.0.1`/private IP) and submit that URL in the Dashboard `Website Inspector` tab.
3. Confirm in the live response and UI:
   - `response_truncated = true`, `response_fetch_complete = false`, `static_html_analysis_complete = false`
   - `inspection_completeness = "partial"`, `verdict = "UNVERIFIED_INCOMPLETE"`
   - Dashboard shows `PARTIAL (TRUNCATED)`, amber warning banner (no green `SAFE SIGNALS DETECTED`), and non-observability disclosure for `login_forms`.
