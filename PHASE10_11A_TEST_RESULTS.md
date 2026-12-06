# Phase 10.11A — Test Results

## 1. Node.js Regression Suites
Command:
```powershell
node --test tests/phase10_10_partial_verdict_fix.test.js tests/phase10_5b_cors_remediation.test.js tests/phase10_5_completeness_and_truncation.test.js tests/phase10_2_integration_validation.test.js tests/phase10_1_inspector_fixes.test.js tests/website_inspector_security.test.js tests/phase5_10_verification.test.js tests/phase5_2_inspection_matrix.test.js tests/phase8_8_fixes.test.js tests/uipath_false_positive_regression.test.js
```
Result:
- **tests:** `38`
- **pass:** `38`
- **fail:** `0`
- **skipped:** `0`
- **duration_ms:** `592.7846`

## 2. Deno Tests
- **Status:** Not executed (`DENO_NOT_INSTALLED`; `index.ts` uses Deno URL imports and top-level `serve`).

## 3. Dashboard Production Build
Command:
```powershell
npm --prefix dashboard run build
```
Result:
- **passed** (`tsc && vite build`, `143 modules transformed`, `1.96s`).

## 4. Diff Integrity Check
Command:
```powershell
git diff --check
```
Result:
- Exit code `0` (no whitespace/conflict errors).
