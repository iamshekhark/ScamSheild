# Phase 10.10 — Test Results

## 1. Node.js Regression Suites
Command:
```powershell
node --test tests/phase10_10_partial_verdict_fix.test.js tests/phase10_5b_cors_remediation.test.js tests/phase10_5_completeness_and_truncation.test.js tests/phase10_2_integration_validation.test.js tests/phase10_1_inspector_fixes.test.js tests/website_inspector_security.test.js tests/phase5_10_verification.test.js tests/phase5_2_inspection_matrix.test.js tests/phase8_8_fixes.test.js tests/uipath_false_positive_regression.test.js
```
Result:
- **tests:** `36`
- **pass:** `36`
- **fail:** `0`
- **skipped:** `0`
- **duration_ms:** `584.299`

## 2. Python Evidence-Fusion & Phase 9 Suites
Command:
```powershell
& "$env:LOCALAPPDATA\Python\pythoncore-3.14-64\python.exe" -m unittest ml/tests/test_phase9_2_evidence_fusion.py ml/tests/test_phase9_3_shared_hosting.py ml/tests/test_phase9_shadow_pipeline.py ml/tests/test_phase9_6_protocol.py ml/tests/test_phase9_7_expansion.py -v
```
Result:
- **Ran 16 tests in 0.238s — OK** (`0` failed, `0` skipped).

## 3. Dashboard Production Build
Command:
```powershell
npm --prefix dashboard run build
```
Result:
- **passed** (`tsc && vite build`, `143 modules transformed`, `1.90s`).
