# ScamShield Phase 6.1 — Test Report

**Date:** 2026-11-26

---

## 1. Commands & Actual Outputs

| Check | Command | Output | Exit Code |
|---|---|---|---|
| Dashboard Build | `npm --prefix dashboard run build` | `tsc && vite build` → `137 modules`, `built in 1.96s` | `0` |
| Node.js Phase 6.1 + 6.0 + Regression | `node --test tests/phase6_1_sandbox_matrix.test.js tests/phase6_payment_verification.test.js tests/payment_verification.test.js tests/ocr_engine.test.js tests/phase5_11_runtime_audit.test.js tests/phase5_10_verification.test.js` | `tests 37 \| pass 37 \| fail 0 \| duration_ms 1594.2922` | `0` |

---

## 2. Response Source Labeling

- **Simulated Sandbox Responses (`37/37` passed):** All 14 Phase E scenarios (valid/invalid beneficiary, name mismatch, missing consent, success/pending/failed payment, settlement pending/confirmed, invalid tx ref, timeout, invalid webhook signature, duplicate webhook, provider unavailable) ran against deterministic simulated provider responses.
- **Live Provider Sandbox Responses (`0` executed):** Not executed because Cashfree and Razorpay sandbox API credentials are not provisioned.
