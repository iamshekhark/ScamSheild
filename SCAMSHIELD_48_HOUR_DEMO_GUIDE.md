# ScamShield — Phase 10: 48-Hour College Project Demonstration Guide

**Date:** 2026-12-06  
**Dashboard URL:** `http://localhost:5173/`  
**Active Production Engine:** Deterministic Security Rules (`detectionEngine.ts`) + Optional Gemini AI  
**Shadow ML Status:** Shadow Mode Only (`production_active: false`, `BRIDGE UNAVAILABLE` when local FastAPI service is stopped)

---

## 1. Local Startup Checklist
1. **Start Dashboard**: `npm --prefix dashboard run dev` -> opens on `http://localhost:5173/`.
2. **Load Chrome Extension**: Open `chrome://extensions/`, enable **Developer mode**, click **Load unpacked**, and select `C:\vs code\scamshield-extension\extension`.
3. **Optional Shadow ML Service**: `uvicorn ml.shadow_service.app:app --host 127.0.0.1 --port 8081` (only if demonstrating live local shadow inference; dashboard & deterministic rules work cleanly without it).
4. **Demo Hygiene**: Zero fake success messages, zero invented scan history, zero live malicious payloads.

---

## 2. Curated 7-Scenario Demonstration Matrix

| # | Scenario | Input / Fixture | Expected Behavior | Observed Behavior |
|---|---|---|---|---|
| 1 | **Benign URL** | `https://example.com/` | Complete static inspection or honest `UNVERIFIED_INCOMPLETE` if minimal HTML; low risk, no false phishing alert. | Pure ML `p = 0.0109` (Legit); Website Inspector returns `risk_score: 0` with explicit static-vs-dynamic coverage disclosure. |
| 2 | **Controlled Phishing URL** | `https://sbi-kyc-update.com/login` | Deterministic rules flag KYC/brand impersonation; Severity Floor prevents ML/AI downgrade. | Observed in recorded scan history (`100 / 100 CRITICAL`, `KYC_ACCOUNT_BLOCK_PHISHING` + `BRAND_LOOKALIKE_DOMAIN`). |
| 3 | **Lookalike / Punycode Fixture** | `https://paypa1.com/login-verify` / `https://xn--pple-43d.com/` | Pure ML misses unseen typosquats; Hybrid Engine catches homoglyph/punycode at `HIGH`/`CRITICAL`. | Pure ML missed (`p = 0.0165` / `0.0158`); Hybrid Engine (`url_holdout_benchmark`) locked `CRITICAL (100)` / `HIGH (62)`. |
| 4 | **Suspicious Download-Link Fixture** | Phase 10.19 `.apk` / `.exe` HTML fixture | Never reports `0/100 SAFE` when `EXECUTABLE_DOWNLOAD_LINK` is emitted; `LOW RISK (30)` or `HIGH`/`CRITICAL` with coercion/threat-intel. | Verified `3/3` in `phase10_19_executable_scoring.test.js` (`LOW RISK 30` without coercion, `HIGH` with coercion). |
| 5 | **Incomplete Inspection Example** | Challenge/SPA/timeout or `>512KB` truncated response | Never becomes `SAFE`; reports `UNVERIFIED_INCOMPLETE` or `UNABLE TO INSPECT`. | Verified in `phase10_10` / `phase10_17` tests and live dashboard `UNVERIFIED / INCOMPLETE EVIDENCE` panel. |
| 6 | **Model-Unavailable Fallback** | Shadow bridge offline (`BRIDGE UNAVAILABLE`) or Gemini unavailable | App stays responsive; deterministic rules protect user without crashing. | Verified on `Shadow Evaluation` (`BRIDGE UNAVAILABLE` info panel) and `phase5_10_verification.test.js`. |
| 7 | **JioMart FP Regression** | `https://www.jiomart.com/` | No false critical phishing alert; legitimate score preserved. | Pure ML `p = 0.0125` (Legit); no false-positive trigger. |
