# Phase 10.5B — CORS Regression Report

## Test Commands & Observed Results

### 1. Node.js CORS, Phase 10, & Security Regression Suites
Command:
```powershell
node --test tests/phase10_5b_cors_remediation.test.js tests/phase10_5_completeness_and_truncation.test.js tests/phase10_2_integration_validation.test.js tests/phase10_1_inspector_fixes.test.js tests/website_inspector_security.test.js tests/phase5_10_verification.test.js tests/phase5_2_inspection_matrix.test.js tests/phase8_8_fixes.test.js tests/uipath_false_positive_regression.test.js
```
Result:
- **tests:** `32`
- **pass:** `32`
- **fail:** `0`
- **skipped:** `0`
- **duration_ms:** `551.9439`

Covered in `tests/phase10_5b_cors_remediation.test.js`:
- `inspect-website/index.ts` has zero `corsHeaders` references and uses `responseCors = corsFor(req)` on all 6 JSON response paths (`401`, `400`, `UNABLE TO INSPECT`, `200`, `catch`).
- Allowed `http://localhost:5173` `OPTIONS` returns `204` with `Access-Control-Allow-Origin: http://localhost:5173` and `Vary: Origin`.
- Rejected `https://evil.example` `OPTIONS` returns `403` with no `Access-Control-Allow-Origin`.
- Allowed `http://localhost:5173` `POST` receives `Access-Control-Allow-Origin: http://localhost:5173` (never `*`).
- Rejected `https://evil.example` `POST` receives `undefined` for `Access-Control-Allow-Origin` (never `*`, never reflected).
- Non-browser server-to-server `POST` (no `Origin`) passes `handleCors` while `Authorization` header enforcement remains intact.

### 2. Python Evidence-Fusion & Phase 9 Suites
Command:
```powershell
& "$env:LOCALAPPDATA\Python\pythoncore-3.14-64\python.exe" -m unittest ml/tests/test_phase9_2_evidence_fusion.py ml/tests/test_phase9_3_shared_hosting.py ml/tests/test_phase9_shadow_pipeline.py ml/tests/test_phase9_6_protocol.py ml/tests/test_phase9_7_expansion.py -v
```
Result:
- **Ran 16 tests in 0.215s — OK** (`0` failed, `0` skipped).

### 3. Dashboard Build
Command:
```powershell
npm --prefix dashboard run build
```
Result:
- **passed** (`tsc && vite build`, `143 modules transformed`, `1.95s`).
