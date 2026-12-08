# Website Inspection Security Report

## 1. SSRF & Network Isolation Controls (`website_intelligence/fetcher.py`)
- **Scheme & Credential Blocking:** Permits `http://` and `https://` only; rejects `file://`, `ftp://`, `javascript:`, `data:`, and URLs with embedded `user:pass@`.
- **Port Policy:** Restricts connections to `{80, 443}` by default.
- **IP & Host Blocking:** Blocks `localhost`, `.localhost`, `.local`, `.internal`, `.lan`, `.test`, `metadata.google.internal`, `metadata`, IPv4 private/loopback/CGNAT/link-local/multicast/reserved (`0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.168.0.0/16`, `>=224`), non-standard decimal/hex/octal IPv4 encodings, and IPv6 loopback/ULA/link-local/IPv4-mapped addresses.
- **DNS Rebinding & Redirects:** Pre-connect + post-connect DNS validation, manual 5-hop redirect limit, redirect-loop detection, and HTTP IP pinning.
- **Resource Limits:** 4s connect / 8s read timeouts, 512 KB streaming body cap, executable extension & binary `Content-Type` blocking.

## 2. Browser Sandboxing (`website_intelligence/dynamic_inspector.py`)
- Isolated Chromium context (`accept_downloads=False`, `permissions=[]`, `ignore_https_errors=False`).
- `page.route("**/*")` validates every outbound request against SSRF policy and enforces `max_requests=40` and `timeout_ms=8000`.
- Zero form submissions, zero credential entry, zero CAPTCHA/auth bypass.

## 3. Privacy & XSS Hardening
- Never stores or logs `input` values (`value_present` boolean only), cookies, session tokens, or raw HTML snapshots.
- Dashboard (`WebsiteInspector.tsx`) renders all extracted strings via React JSX auto-escaping without `dangerouslySetInnerHTML`.
- FastAPI service (`service.py`) enforces CORS allowlist (`localhost:5173`, `127.0.0.1:5173`, `localhost:3000`, `127.0.0.1:3000`) and 60 req/min sliding-window rate limiting.
