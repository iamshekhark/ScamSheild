# ScamShield Phase 10.0 — Controlled Test Dataset Report

**Scope:** Controlled synthetic & authorized local fixtures only (no live crawling; synthetic counts kept strictly separate from real-world observations).

## 1. Existing Regression Suites Run
- `tests/website_inspector_security.test.js` + `tests/phase5_2_inspection_matrix.test.js` + `tests/phase8_8_fixes.test.js` + `tests/phase5_10_verification.test.js`: **16/17 passed, 1 failed** (`phase5_10_verification.test.js:54` regex mismatch on `WebsiteInspector.tsx`).

## 2. Phase 10.0 Controlled 22-Case Matrix
- **Legitimate (`8`):** Banking (`onlinesbi.sbi`), Government (`irs.gov`), E-commerce (`amazon.in`), OAuth (`accounts.google.com`), University (`ocw.mit.edu`), Docs (`docs.python.org`), Shared Hosting (`vitest-docs.vercel.app`), JS SPA (`portal.azure.com`).
- **Malicious (`9`):** Credential harvesting (`paypal-verify-session.vercel.app/login`), Fake banking (`sbi-reward-points-claim.xyz/update-kyc`), Fake payment (`checkout-razorpay-refund.xyz/pay`), Brand impersonation (`amaz0n-security-verify.xyz/login`), Fake support (`certified-helpdesk-alert.top/support`), External credential collection (`signincorrect.framer.website/`), Fake remote support (`microsoft-defender-alert.xyz/teamviewer`), Malicious download (`critical-update-apk.xyz/device.apk`), Suspicious redirect (`auth-redirect.pages.dev/?next=https://evil.xyz`).
- **Incomplete Inspection (`5`):** CAPTCHA, Cloudflare challenge, HTTP 403, Empty JS SPA shell (`app-spa-shell.vercel.app/`), Timeout.
