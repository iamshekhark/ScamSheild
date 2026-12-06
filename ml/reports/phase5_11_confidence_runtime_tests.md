# ScamShield Phase 5.11 — Confidence Runtime Tests (Cases A–E)

**Date:** 2026-11-26  
**Test Suite:** `tests/phase5_11_runtime_audit.test.js` (`5.11-1`)

---

## 1. Observed Runtime Outputs

| Case | Condition | `risk_score` | `detection_confidence` | `confidence_calibration_status` | `model_probability` | `confidence_level` |
|---|---|---|---|---|---|---|
| **A** | Gemini unavailable + 0 rules | `0` | `null` | `fallback_unavailable` | `null` | `unavailable` |
| **B** | Gemini unavailable + deterministic rules | `>= 90` | `85` | `uncalibrated_heuristic` | `null` | `high` |
| **C** | Gemini available (`conf: 0.9`) + 0 rules | `5` | `88` | `uncalibrated_ai` | `null` | `high` |
| **D** | Gemini available (`conf: 0.92`) + malicious rules | `>= 90` | `89` | `uncalibrated_heuristic` | `null` | `high` |
| **E** | Candidate ML bridge unavailable | Unchanged | Unchanged | Unchanged | `null` | Unchanged |

---

## 2. Acceptance Verification

- No hardcoded `70%` is surfaced as calibrated confidence (`detection_confidence: null`, `confidence_score: null`, UI renders `Unavailable (Fallback)`).
- Missing `model_probability` remains `null` / `Unavailable (No ML executed)`.
- `risk_score` and `detection_confidence` remain strictly separated in backend JSON, UI cards (`WebsiteInspector.tsx`), and exported JSON.
