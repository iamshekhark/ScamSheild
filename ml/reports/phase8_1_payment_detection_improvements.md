# Phase 8.1: Payment Detection Improvements

- Added `REVERSE_COLLECT_FRAUD` coverage for UPI collect-approval / payment-reversal / failed-payment-recovery lures in `extension/rules.js`.
- Added `FAKE_SUPPORT_NUMBER` (personal 10-digit mobile numbers paired with refund/support/helpline, excluding `1800` toll-free numbers).
- Added `FAKE_SETTLEMENT_CLAIM` and malformed UTR reference validation (`\b\d{12}\b` check when UTR/RRN label is present).
- Added `payment_risk_status` (`SAFE INDICATION`, `SUSPICIOUS`, `HIGH RISK`, `CRITICAL`, `UNKNOWN`) while keeping `payment_status: "unverified"` strictly separate.
