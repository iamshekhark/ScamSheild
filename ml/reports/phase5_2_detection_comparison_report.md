# ScamShield Phase 5.2 — Detection Mode Comparison Report

**Date:** 2026-11-26  
**Test Matrix:** `20` realistic cases (`12` legitimate, `8` malicious) executed in `tests/phase5_2_inspection_matrix.test.js`

---

## 1. Mode A vs Mode B vs Mode C Comparison

| Test Case | Expected | Mode A (URL-Only) | Mode B (Content-Only) | Mode C (Full Inspection) |
|---|---|---:|---:|---:|
| Amazon Homepage / Product / Checkout | Legit | 0 | 0 | 0 |
| IRCTC Booking / Fraud Awareness | Legit | 0 | 0 | 0 |
| **Paytm Payment Gateway** | Legit | **0** | **90 (FP)** | **90 (FP)** |
| HDFC / SBI / Microsoft / Google / GitHub / Razorpay | Legit | 0 | 0 | 0 |
| Amazon Lookalike (`amaz0n-security-verify.xyz`) | Threat | 90 | 0 | **100** |
| SBI Fake KYC Phishing (`sbi-yono-kyc-portal.top`) | Threat | 30 | 100 | **100** |
| Paytm Fake Refund (`paytrn-refund-desk.icu`) | Threat | 90 | 90 | **100** |
| Microsoft Fake Support (`microsoft-certified-helpline.online`) | Threat | 30 | 0 | **30 (Miss)** |
| IRCTC Advance-Fee Lottery (`irctc-lucky-draw-winner.club`) | Threat | 30 | 70 | **75** |
| Malicious APK Download (`quick-support-update.click`) | Threat | 30 | 0 | **30 (Miss)** |
| **Stealth External Form on Neutral URL** | Threat | **0 (Miss)** | 90 | **100** |
| **HDFC Reward Phishing** (`hdfcbank-reward-claim.site`) | Threat | 30 | **0 (Miss)** | **90** |

---

## 2. Key Conclusions

1. **Where Full Inspection (Mode C) Improves Detection:**
   - Catches `Stealth External Form on Neutral URL` (`0 -> 100`) and `HDFC Reward Phishing` (`30 -> 90`) via `EXTERNAL_CREDENTIAL_FORM` (`<form action=...>` to an external domain + password/OTP/card input), and elevates `SBI Fake KYC` (`30 -> 100`) and `IRCTC Advance-Fee` (`30 -> 75`).
2. **Where Website Content Introduces False Positives:**
   - `Paytm Payment Gateway` (`0 -> 90`) because email-tuned `CREDENTIAL_HARVESTING_OTP` fires on legitimate checkout OTP prompts.
3. **Where Mode C Still Misses Threats (`< 40`):**
   - `Microsoft Fake Support` (`30`) and `Malicious APK Download` (`30`) because `hasDownloadLink` and remote-support (`TeamViewer`/`AnyDesk`) strings are not yet wired into `inspect-website` deterministic indicators.
