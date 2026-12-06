# ScamShield Phase 5.2 — SSRF & Security Validation Report

**Date:** 2026-11-26  
**Target:** `supabase/functions/inspect-website/index.ts`  
**Suites:** `tests/website_inspector_security.test.js`, `tests/phase5_2_inspection_matrix.test.js`

---

## 1. Verified Security Controls

- **IPv4/IPv6/Nonstandard IP & Metadata Blocking (`tests/website_inspector_security.test.js`):**
  - Executed `isPrivateOrReservedTargetHost` against `24` blocked targets (`localhost`, `sub.localhost`, `127.0.0.1`, `127.1`, `2130706433`, `0x7f000001`, `0177.0.0.1`, `017700000001`, `10.0.0.1`, `172.16.0.1`, `192.168.1.10`, `100.64.0.1`, `169.254.169.254`, `metadata.google.internal`, `::1`, `[::1]`, `fc00::1`, `fd12:3456::1`, `fe80::1`, `::ffff:127.0.0.1`, `::ffff:7f00:1`, `0:0:0:0:0:ffff:127.0.0.1`, `printer.local`, `service.internal`) and `5` public hosts (`8.8.8.8`, `1.1.1.1`, `www.irctc.co.in`, `www.amazon.in`, `secure.paytmpayments.com`) — all passed.
- **Oversized Content & Malformed HTML (`tests/phase5_2_inspection_matrix.test.js`):**
  - Verified `readBodyWithCap` against a live local `127.0.0.1` HTTP server streaming `700 KB`: truncated cleanly at `512 KB` (`524,288` bytes).
  - Verified `parseUntrustedHtml` safely strips `<script>` payloads on malformed HTML (`<title>Broken Title...<script>alert(1)</script>`).
- **Redirect Loops, Slow Responses, & Dangerous Content Types (Code-Inspected):**
  - `visitedUrls.has(currentUrl)` aborts redirect cycles; `redirect: "manual"` re-validates every `Location` hop (max 5); `AbortController` enforces `8000 ms` timeout; `BLOCKED_CONTENT_TYPES` and executable URL extensions abort binary responses.

---

## 2. Connection-Time Destination Validation

- **Plain HTTP:** `inspect-website/index.ts` pins the validated public `resolvedIps[0]` directly into `fetchUrl` with a `Host` header, ensuring connection-time IP enforcement.
- **HTTPS:** Deno `fetch()` requires the hostname for TLS SNI and does not expose the peer socket `remoteAddr`; `inspect-website` mitigates TTL=0 DNS rebinding via pre-fetch and post-fetch `Deno.resolveDns` checks. Full socket-level enforcement for HTTPS in production requires egress firewalling or an outbound proxy.
