# ScamShield Website Intelligence — Local Mentor Demo Guide

## 1. Starting the Local Services
1. **Start Website Intelligence API** (port 8790):
   ```powershell
   & "C:\Users\shekh\AppData\Local\Python\pythoncore-3.14-64\python.exe" -m uvicorn website_intelligence.service:app --host 127.0.0.1 --port 8790
   ```
2. **Start React Dashboard** (port 5173):
   ```powershell
   npm run dev:dashboard
   ```
3. Open `http://localhost:5173`, navigate to **Website Inspector**, and inspect synthetic local or authorized public pages.

## 2. Eight Demonstration Scenarios (Synthetic / Authorized Only)
1. **Legitimate Newsletter Form** — `EMAIL` field only, same-origin action → `SAFE SIGNALS DETECTED` (0/100).
2. **Legitimate Login Form** — `EMAIL` + `PASSWORD`, same-origin action, no coercion → `SAFE SIGNALS DETECTED` (0/100).
3. **Synthetic Phishing Login Page** — Visually imitates Google on an unverified domain with credential fields → `CRITICAL RISK`, `BRAND_IMPERSONATION_SUSPECTED`.
4. **Password & OTP Harvesting Form** — `PASSWORD` + `OTP` + urgency warning submitting externally → `CRITICAL RISK`, `CROSS_ORIGIN_CREDENTIAL_SUBMISSION`.
5. **Suspicious External Form Destination** — Form posts to lookalike/risky TLD (`g00gle-verify.xyz`) → `SUSPICIOUS_EXTERNAL_DESTINATION` + `SUSPICIOUS_EXTERNAL_FORM_ACTION`.
6. **Embedded Google Form** — Recognized as `Google Forms` (`VERIFIED_THIRD_PARTY_PROVIDER` / `CROSS_ORIGIN_CONTENT_NOT_INSPECTED`); ordinary info = `SAFE SIGNALS DETECTED`, password/OTP = `HIGH RISK`.
7. **JavaScript-Generated Form (SPA)** — Static pass returns `PARTIAL` / `UNVERIFIED_INCOMPLETE`; dynamic Playwright pass (when enabled) returns `COMPLETE_WITH_DYNAMIC_CONTENT` and extracts the hydrated form.
8. **Incomplete / Blocked Inspection** — SSRF target (`http://169.254.169.254/...`) or CAPTCHA/403 returns `UNABLE TO INSPECT` or `UNVERIFIED_INCOMPLETE` — never a green `SAFE` badge.
