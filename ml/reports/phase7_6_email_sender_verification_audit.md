# Phase 7.6: Email Sender Verification Audit

## Verified Controls (`7.6-2`)
- **Genuine Official Sender (`@hdfcbank.com`, `@amazon.jobs`, `@irctc.co.in`, `@paytm.com`, `@github.com`):** Clean security notifications are not falsely rejected (`0/300` FPs in `7.6-5`).
- **Spoofed Display Name (`HDFC Bank <alerts@hdfc-verify.xyz>`):** Triggered `BRAND_IMPERSONATION` (`risk_score >= 65`).
- **Official Sender Containing Suspicious External Link (`HDFC Bank <alerts@hdfcbank.com>` + `http://hdfcbank-kyc.xyz/login`):** `isOfficialSender` does NOT suppress phishing indicators when embedded links are suspicious (`risk_score >= 65`).
