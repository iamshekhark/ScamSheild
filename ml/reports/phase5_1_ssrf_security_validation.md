# ScamShield Phase 5.1 — SSRF & Security Validation Report

**Date:** 2026-11-26  
**Target:** `supabase/functions/inspect-website/index.ts`  
**Test Suite:** `tests/website_inspector_security.test.js`

---

## 1. Security Controls Audited & Hardened

| Vector | Enforcement in `inspect-website/index.ts` | Verification |
|---|---|---|
| **IPv4 Private / Reserved / CGNAT** | Blocks `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.168.0.0/16`, `>=224.0.0.0`. | Executed in `tests/website_inspector_security.test.js` (PASS) |
| **Nonstandard IP Representations** | `parseNonstandardIpv4ToUint32` parses decimal (`2130706433`), hex (`0x7f000001`), octal (`0177.0.0.1`, `017700000001`), and shorthand (`127.1`) into 32-bit integers before range checks. | Executed in `tests/website_inspector_security.test.js` (PASS) |
| **IPv6 & IPv4-Mapped IPv6** | Blocks `::`, `::1`, `[::1]`, `fc00::/7`, `fe80::/10`, `ff00::/8`, `::ffff:127.0.0.1`, `::ffff:7f00:1`, and `0:0:0:0:0:ffff:127.0.0.1` (fixed gap caught during Phase 5.1 testing). | Executed in `tests/website_inspector_security.test.js` (PASS) |
| **Localhost & Cloud Metadata** | Blocks `localhost`, `*.localhost`, `metadata.google.internal`, `metadata`, `*.local`, `*.internal`, `*.lan`, `*.test`. | Executed in `tests/website_inspector_security.test.js` (PASS) |
| **Redirect Loops & Redirects to Internal IPs** | `visitedUrls` set aborts cycles immediately; `redirect: "manual"` re-runs `assertSafeTarget` + DNS checks on every `Location` hop (max 5). | Structural test in `tests/website_inspector_security.test.js` (PASS) |
| **Oversized & Slow Responses** | `AbortController` timeout (`8000 ms`) + streaming `readBodyWithCap(res, 512 * 1024)` cancels body stream upon reaching 512 KB. | Structural test in `tests/website_inspector_security.test.js` (PASS) |
| **Dangerous File Responses** | Blocks `.exe`, `.apk`, `.msi`, `.bat`, `.scr`, `.dmg`, `.pkg` URLs and binary/executable `Content-Type` headers before body read. | Structural test in `tests/website_inspector_security.test.js` (PASS) |
| **Embedded Credentials** | Rejects `u.username || u.password` in URL authority. | Structural test in `tests/website_inspector_security.test.js` (PASS) |

---

## 2. Connection-Destination Validation & Honest Runtime Limitation

- **Plain HTTP (`http://`)**: `safeFetchWithRedirects` pins the validated resolved IP directly into `fetchUrl` (`http://<resolvedIp>/...`) with a `Host` header, so `fetch()` connects directly to the validated destination IP without a second DNS lookup.
- **HTTPS (`https://`)**: Standard Deno `fetch()` requires the hostname for TLS SNI and does not expose the underlying socket `remoteAddr` after handshake. Therefore, `inspect-website` performs **pre-fetch AND post-fetch `Deno.resolveDns`** stability verification, discarding the response if DNS resolves to a private/reserved IP. For full connection-level isolation in production, Supabase egress firewalling or a dedicated outbound SSRF proxy (e.g., `smokescreen`) is recommended.
