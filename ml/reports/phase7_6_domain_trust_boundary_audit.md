# Phase 7.6: Domain Trust Boundary Audit

## Audited Domains
`amazon.jobs`, `paytm.in`, `irctc.co.in`, `indianrail.gov.in`, `razorpay.com`, `rzp.io`, `indiapost.gov.in`, `mozilla.org`, `support.mozilla.org`, `mit.edu`, `ocw.mit.edu`, `f-droid.org`, `linkedin.com`.

## Finding & Fix During Audit
- **Issue Caught by `7.6-1`:** `extension/rules.js` flagged `amazon.jobs.attacker-verify.xyz` (token `"amazon"`), but missed `rzp.io.attacker-verify.xyz` because `rzp.io` did not contain the token `"razorpay"`.
- **Fix Applied:** Added full-domain subdomain deception check in `extension/rules.js` (`parts.slice(0, -2).join(".")` matched against `b.domains`), matching `detectionEngine.ts`.
- **Verified:** Exact hosts, valid subdomains, and trailing-dot hosts (`d.`) pass cleanly; embedded attacker domains (`<d>.attacker-verify.xyz`), Punycode lookalikes (`xn--pypal-4ve.com`), and non-HTTPS/suspicious-keyword URLs on official hosts (`http://account.amazon.jobs/verify-kyc`) are properly flagged (`7.6-1` passing).
