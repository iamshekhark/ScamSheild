# ScamShield Phase 5.10 — Confidence Audit (`70%` Trace)

**Date:** 2026-11-26  
**Scope:** Trace every location where confidence is computed, defaulted, hardcoded, returned, or displayed, with emphasis on the `MEDIUM (70%)` UI readout.

---

## 1. Exact Root Cause of `MEDIUM (70%)`

When Gemini AI is unavailable (`aiResult === null` or `aiResult.available === false`) **and** deterministic rules produce zero indicators (`ruleIndicators.length === 0`), the exact code path was:

1. `supabase/functions/_shared/detectionEngine.ts` (`combineHybridScore`, lines 608–621):
   ```ts
   const ruleConf = hasRuleSignals ? 0.85 : 0.7;
   ```
   `0.7` is a **hardcoded fallback constant**, not a calibrated probability and not an empirical accuracy score.
2. `supabase/functions/inspect-website/index.ts`:
   Mapped `hybrid.confidence` (`0.7`) to:
   - `confidence_level`: `"medium"` (`0.7 >= 0.55 && < 0.8`)
   - `confidence_score`: `70` (`Math.round(0.7 * 100)`)
3. `dashboard/src/components/WebsiteInspector.tsx`:
   Rendered `report.confidence_level.toUpperCase()` + ` (${report.confidence_score}%)` as `MEDIUM (70%)`, and exported it in the JSON report.

---

## 2. Inventory of All Confidence Constants & Fallbacks

| File | Location | Value | Nature |
|---|---|---|---|
| `supabase/functions/_shared/detectionEngine.ts` | `calculateDeterministicScore` | `0.9` (empty indicators) | Heuristic baseline |
| `supabase/functions/_shared/detectionEngine.ts` | `combineHybridScore` | `0.7` (no AI + no rule signals) / `0.85` (no AI + rule signals) | **Fallback constant** |
| `supabase/functions/_shared/detectionEngine.ts` | `combineHybridScore` | `0.8` (when `aiResult.confidence` missing) | Fallback constant |
| `supabase/functions/_shared/geminiClient.ts` | `callGeminiAnalysis` | `0.8` (`parseFloat(parsed.confidence) \|\| 0.8`) | LLM fallback constant |
| `supabase/functions/inspect-website/index.ts` | `sections.ai_analysis` | `0.75` fallback when `aiRes.confidence` falsy | Presentation fallback |

---

## 3. Repair Applied (Phase A & B)

1. **`supabase/functions/_shared/detectionEngine.ts`**:
   - Added `detection_confidence: number | null`, `confidence_calibration_status: "uncalibrated_heuristic" | "uncalibrated_ai" | "fallback_unavailable"`, and `is_fallback_confidence: boolean`.
   - Kept legacy `confidence: 0.7` only for backward compatibility while setting `detection_confidence: null` and `confidence_calibration_status: "fallback_unavailable"` when no AI or rule evidence exists.
   - `finalScore` and `classification` were **not changed**.
2. **`supabase/functions/inspect-website/index.ts`**:
   - Separated response fields: `risk_score`, `detection_confidence`, `model_probability: null`, `confidence_calibration_status`, `inspection_completeness`, `verification_status: "unverified"`, `ground_truth_status: "unreviewed"`.
   - `confidence_score` and `detection_confidence` are `null` when fallback-only (`confidence_level: "unavailable"`).
3. **`dashboard/src/components/WebsiteInspector.tsx`**:
   - Displays `Risk Score`, `Detection Confidence` (`Unavailable (Fallback)` + `confidence_calibration_status`), `Model Probability` (`Unavailable (No ML executed)`), `Inspection Completeness`, and `Verification / Ground Truth` separately.
