# ScamShield — Local Mentor Demonstration Guide

## 1. Project Introduction
**ScamShield** is an explainable, multi-channel scam and phishing defense platform combining:
1. A **Chrome Extension** (`extension/`, Manifest V3 v2.0.0) for real-time local URL and page protection.
2. A **SOC Web Insights Dashboard** (`dashboard/`, React 18 + TypeScript + Vite) at `http://localhost:5173/`.
3. A **Supabase Cloud Backend** (`twrdubnndhgbqlaeeabl`) providing JWT authentication, Postgres/RLS storage, and SSRF-hardened Edge Functions (including `inspect-website` v18).

## 2. Architecture
- **Frontend Dashboard (`http://localhost:5173/`):** React + Vite (`dashboard/package.json`), connecting to Supabase Cloud via `dashboard/.env.local`.
- **Website Inspector (`inspect-website` v18):** Runs on Supabase Edge Runtime with `verify_jwt: true`, `corsFor(req)` origin validation, SSRF IP/host blocking, fail-closed DNS validation, redirect-chain verification (`MAX_REDIRECTS = 5`), 512 KB streaming body cap, deterministic rules, threat-intelligence lookup, and fail-closed completeness gating (`UNVERIFIED_INCOMPLETE`).
- **Chrome Extension (`extension/`):** MV3 service worker (`background.js`), popup (`popup.html`), and content guard (`content_guard.js`) with offline heuristic scanning (`rules.js`).

## 3. Reliable Local Startup Guide
1. **Start the Dashboard:**
   ```powershell
   cd "c:\vs code\scamshield-extension"
   npm --prefix dashboard run dev
   ```
   Open `http://localhost:5173/` in Chrome/Edge and sign in with your existing ScamShield account.
2. **Load the Chrome Extension Locally:**
   - Open `chrome://extensions/` and enable **Developer mode**.
   - Click **Load unpacked** and select `c:\vs code\scamshield-extension\extension`.
   - Pin **ScamShield — AI Scam & Phishing Defender** (`v2.0.0`).

## 4. Internet-Dependent vs. Offline Features
| Feature | Connectivity Required | Notes |
|---|---|---|
| Dashboard Sign-In / Session Refresh | **Internet required** | Authenticates against Supabase Cloud (`twrdubnndhgbqlaeeabl`). |
| Live Website Inspector (`inspect-website` v18) | **Internet required** | Cloud Edge Function fetches target URLs and queries `threat_intelligence`. |
| AI Threat Insights / Payment / Email Sync | **Internet required** | Invokes Supabase Edge Functions / cloud DB. |
| Chrome Extension URL Heuristic Scan | **Works offline** | Local deterministic rules run in-browser without backend calls. |

## 5. Recommended 10–15 Minute Mentor Demonstration Sequence
1. **Minutes 0–2 (Problem & Architecture):** Introduce ScamShield's defense-in-depth architecture (Extension + React SOC Dashboard + SSRF-hardened Supabase Edge Functions).
2. **Minutes 2–5 (Dashboard Overview & Telemetry):** Show `Dashboard Overview` (`Total Audits Recorded`, `Observed Scan Risk Summary`, and `Detection Engine Telemetry` showing shadow-only ML mode).
3. **Minutes 5–9 (Live Website Inspector — Core Security Demo):**
   - **Demo A (`https://example.com`):** Show `UNVERIFIED_INCOMPLETE` (amber badge), `0/100` (`"0/100 means no risk indicators were observed in the inspected content. It does not mean the website has been verified safe."`), `PARTIAL`, and the **Checks Completed vs. Not Inspected** breakdown (`Static HTML analysis: Partial`, `Dynamic JavaScript-rendered content: Not inspected`, `Static URL and threat-intelligence checks: Not confirmed`).
   - **Demo B (`https://nonexistent-demo-fixture.invalid`):** Show fail-closed DNS protection (`UNABLE TO INSPECT`, `Website could not be reached for inspection.`, `Risk Score: Unavailable`).
4. **Minutes 9–12 (Payment Fraud Shield, AI Insights & Scan History):** Walk through `Payment Fraud Shield`, `AI Threat Insights`, and `Scan History` filtering.
5. **Minutes 12–15 (Chrome Extension & Q&A):** Show the unpacked MV3 extension popup in Chrome, then review security controls, limitations, and future work.

## 6. Fallback Synthetic Demonstration Data (If Internet Is Disrupted)
*Clearly labeled as synthetic fallback examples (not live responses):*
- **Synthetic Complete Static Page:** `verdict: "SAFE SIGNALS DETECTED"`, `risk_score: 0`, `Static HTML analysis: Completed`, `Dynamic JavaScript-rendered content: Not inspected`.
- **Synthetic Oversized (>512 KB) Login Page (`tests/phase10_5_completeness_and_truncation.test.js`):** `response_truncated: true`, `state: "partial"`, `verdict: "UNVERIFIED_INCOMPLETE"`, `risk_score: 0`.
- **Synthetic Blocked HTTP 403 (`tests/phase10_13_inspector_ux.test.js`):** `verdict: "UNVERIFIED_INCOMPLETE"`, `Website reachability: Partial`, `"Server responded, but access to page content was restricted."`.

## 7. Security Features, Known Limitations & Future Improvements
- **Security Features:** Fail-closed completeness gating (`UNVERIFIED_INCOMPLETE`), SSRF private/loopback IP blocking, DNS rebinding checks, 512 KB body cap, `verify_jwt: true`, and origin-validated CORS (`corsFor(req)`).
- **Known Limitations:**
  - `inspect-website` v18 parses static HTML only (`dynamic_content_inspected: false`); JS-rendered DOM is not executed server-side.
  - Navigating to `Email Protection` logs one React dev warning (`EmailProtection.tsx:45:3` `setState` during render of `App`).
  - On narrow mobile viewports (`390x844`), `Dashboard Overview`'s `Recent Security Interceptions` table overflows horizontally (desktop `1280x800` and `Website Inspector` render cleanly).
- **Future Improvements:** Headless/sandboxed dynamic DOM inspection for JS-heavy login pages, fixing the `EmailProtection.tsx` render warning and mobile table `overflow-x: auto` wrapper, and deploying the dashboard to Cloudflare Pages with `ALLOWED_ORIGINS` configured.
