# ScamShield Phase 5 — Security Audit (`inspect-website` Edge Function)

**Date:** 2026-11-26  
**Target:** `supabase/functions/inspect-website/index.ts`  
**Verification Suite:** `tests/website_inspector_security.test.js`

---

## 1. Threat Model & Mitigations

| Risk | Mitigation Implemented | Verification |
|---|---|---|
| **SSRF (Localhost / Private IPs / Cloud Metadata)** | Blocks `localhost`, `*.local`, `*.internal`, IPv4 loopback (`127.0.0.0/8`), RFC1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), link-local/metadata (`169.254.0.0/16`), CGNAT (`100.64.0.0/10`), IPv6 `::1`, `fe80::/10`, `fc00::/7`, and IPv4-mapped IPv6 (`::ffff:...`). | `tests/website_inspector_security.test.js` (PASS) |
| **DNS Rebinding** | Resolves A/AAAA records via `Deno.resolveDns` prior to connecting and validates every returned IP against private/reserved CIDR ranges. | Verified in `inspect-website/index.ts` |
| **Open Redirects to Internal Hosts** | Uses `redirect: "manual"`, caps redirects (max 5 hops), and re-validates every `Location` target URL and its resolved DNS IPs before following. | Verified in `inspect-website/index.ts` |
| **Non-HTTP Schemes / Credentials in URL** | Rejects `javascript:`, `data:`, `file:`, `ftp:`, and URLs with embedded `username:password@` authority. | `tests/website_inspector_security.test.js` (PASS) |
| **Memory Exhaustion / Slowloris** | Enforces fetch `AbortController` timeout and streams response body up to a strict byte cap. | Verified in `inspect-website/index.ts` |
| **Executable / Binary Content** | Rejects executable/archive MIME types (`application/x-msdownload`, `application/vnd.android.package-archive`, `application/zip`, etc.) and returns `UNABLE TO INSPECT` / risk warning instead of parsing binary payloads. | Verified in `inspect-website/index.ts` |
| **HTML/XSS Injection in Dashboard** | `WebsiteInspector.tsx` renders extracted strings via React text nodes only (no `dangerouslySetInnerHTML`) and `inspect-website` strips `<script>`/`<style>` tags before text extraction. | Verified in `WebsiteInspector.tsx` & `inspect-website/index.ts` |

---

## 2. Production & Auth Boundaries

- Reuses `_shared/cors.ts`, `_shared/detectionEngine.ts`, and `_shared/geminiClient.ts`.
- Does not store user-submitted passwords, OTPs, CVVs, or UPI PINs.
- Edge Function has **not** been deployed to production.
