# Phase 7.5: Legitimate Hard-Negative Dataset

Stored in [tests/phase7_5_frr_dataset.json](file:///c:/vs%20code/scamshield-extension/tests/phase7_5_frr_dataset.json) with explicit provenance separation (`synthetic_hard_negative`, `historical_regression`, `synthetic_control`):
- **Website (`15` legitimate + `8` malicious):** `account.amazon.jobs`, `www.amazon.jobs`, `passport.amazon.jobs`, LinkedIn OAuth, Microsoft OAuth, Google OAuth, Apple OAuth, `securegw.paytm.in`, `irctc.co.in`, `netbanking.hdfcbank.com`, `checkout.razorpay.com`, `indiapost.gov.in`, `support.mozilla.org`, `ocw.mit.edu`, `f-droid.org`, plus 8 spoofed/IP/punycode controls.
- **Email (`6` legitimate + `4` malicious):** Official security/application/booking/receipt/dispatch alerts from `@hdfcbank.com`, `@amazon.jobs`, `@irctc.co.in`, `@paytm.com`, `@indiapost.gov.in`, `@github.com`, plus 4 spoofed controls.
- **Message (`6` legitimate + `5` malicious):** Official HDFC/Paytm OTPs, India Post `"no extra fee"` notice, Amazon `"released from customs"`, UPI debit alert, IRCTC ticket SMS, plus 5 scam controls.
- **Payment (`4` legitimate + `4` malicious):** Valid UPI VPAs, QR order, UTR-backed receipt, plus reverse-collect, fake settlement, and missing-UTR controls.
