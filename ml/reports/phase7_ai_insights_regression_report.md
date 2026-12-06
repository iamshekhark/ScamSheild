# Phase 7: AI Insights Regression Report

## Regression Scope
All existing deterministic, ML audit, OCR, SSRF, and PayU payment verification suites were re-executed after the final Phase 7 edits:

- `tests/ocr_engine.test.js`: **14/14 passing** (`payment_status` invariant `'unverified'` preserved).
- `tests/payment_verification.test.js`: **9/9 passing** (UPI syntax & reverse-collect rules unchanged).
- `tests/phase5_10_verification.test.js`: **5/5 passing** (confidence separation & AI-unavailable invariants unchanged).
- `tests/phase5_11_runtime_audit.test.js`: **3/3 passing** (13-fixture HTTP completeness & review security unchanged).
- `tests/phase6_2_edge_function_diagnosis.test.js`: **3/3 passing** (edge function error handling & auth unchanged).
- `tests/phase6_payment_verification.test.js`: **4/4 passing** (PayU beneficiary, settlement, and SHA-512 webhook verification unchanged).
- `tests/rules.test.js`: **14/14 passing** (core scam/URL/Hinglish/UPI detection rules unchanged).
- `tests/website_inspector_security.test.js`: **4/4 passing** (SSRF IPv4/IPv6/metadata blocks and inspector UI unchanged).

## Unchanged Guarantees
- No production Edge Functions were deployed.
- No production database schemas or records were modified.
- No shadow ML models were activated.
- Deterministic risk scores, verdicts, and PayU verification results remain independent of Gemini.
