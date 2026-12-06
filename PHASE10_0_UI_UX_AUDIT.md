# ScamShield Phase 10.0 — Website Inspector UI/UX Audit

**Component Inspected:** `dashboard/src/components/WebsiteInspector.tsx`

1. **Separated Fields Rendered:**
   - **Risk Score:** `report.risk_score/100` (labeled `"Heuristic & rule severity score"`), or `"Unavailable"` when `null`.
   - **Model Confidence vs Deterministic Rules:** When `typeof report.model_probability === "number"`, shows `detection_confidence` + `confidence_calibration_status`; otherwise renders `"Analysis performed using deterministic security rules."` (no fabricated `70%` fallback).
   - **Inspection Completeness:** Displays `COMPLETE` / `PARTIAL` / `INCOMPLETE` / `FAILED` and `challenge_type` when detected.
   - **Verification / Ground Truth:** Displays `"Verification is not available for this result."` when `unreviewed`.
2. **UI/UX Defect Found (P0):**
   - Because `inspect-website/index.ts` returns `verdict: "SAFE SIGNALS DETECTED"` even when `inspection_completeness === "incomplete"`, `WebsiteInspector.tsx:276-280` renders a **green `#10b981` `"SAFE SIGNALS DETECTED"` badge** on CAPTCHA/403/JS-shell pages!
   - An incomplete/failed inspection must render an amber/slate `"UNABLE TO INSPECT"` or `"INCOMPLETE INSPECTION"` badge instead of green `"SAFE SIGNALS DETECTED"`.
