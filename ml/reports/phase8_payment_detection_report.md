# Phase 8 — Payment Detection Report

## Enhancements (`extension/rules.js`)
- `REVERSE_COLLECT_FRAUD`: Detects collect-request / "enter UPI PIN to receive money" / refund-approval lures.
- `FAKE_SUPPORT_NUMBER`: Flags personal 10-digit numbers posing as customer care/refund helplines while excluding legitimate `1800` toll-free numbers.
- `FAKE_SETTLEMENT_CLAIM`: Flags unverified "amount credited / settled / UTR verified" claims paired with malformed or missing 12-digit UTR references (`\b\d{12}\b`).
- `payment_risk_status`: 6-state classification (`SAFE`, `LOW_RISK`, `MEDIUM_RISK`, `HIGH_RISK`, `CRITICAL_SCAM`, `UNKNOWN`) while keeping `payment_status: "unverified"` so deterministic rules never claim bank settlement verification.

## Verification
- `node --test tests/phase8_1_payment_detection.test.js tests/payment_verification.test.js tests/ocr_engine.test.js`: **26/26 passing**.
- `node --test tests/phase8_1_payment_detection.test.js`: **3/3 passing** (0% FPR on legitimate controls, 100% recall on Phase 8.1 malicious test cases, `UNKNOWN` on empty input).
