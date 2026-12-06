# Phase 8.1: Payment Regression Report

- `node --test tests/phase8_1_payment_detection.test.js tests/payment_verification.test.js tests/ocr_engine.test.js`:
  - Legitimate payment controls: `0/5` FPs (`0.00%` FPR, `100.00%` specificity).
  - Malicious payment scams: `7/7` detected (`0.00%` FNR, `100.00%` recall, `100.00%` precision).
  - All existing `payment_verification.test.js` (`9/9`) and `ocr_engine.test.js` (`14/14`) tests passing.
