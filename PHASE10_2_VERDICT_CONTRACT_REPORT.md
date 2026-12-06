# Phase 10.2 — Verdict Contract Report

## End-to-End Contract Verification
Traced and verified across:
1. **Backend Edge Function:** `supabase/functions/inspect-website/index.ts`
2. **Shadow Evidence Fusion:** `ml/phase9/evidence_fusion.py`
3. **Dashboard UI:** `dashboard/src/components/WebsiteInspector.tsx`

## Contract Rules

### 1. Edge Function (`supabase/functions/inspect-website/index.ts`)
- `assessInspectionCompleteness` is evaluated before assigning the final `verdict`.
- When `completeness.state` is `"incomplete"` or `"failed"` and `hybrid.finalScore <= 20`, `inspect-website/index.ts` returns `verdict = "UNVERIFIED_INCOMPLETE"`.
- The independently calculated risk score (`hybrid.finalScore`) is preserved and is not artificially inflated solely due to incomplete inspection.
- Incomplete or failed inspections never return `SAFE SIGNALS DETECTED`.

### 2. Evidence Fusion (`ml/phase9/evidence_fusion.py`)
- Applies completeness gating uniformly to both PaaS and non-PaaS URLs: `not dom_inspected` → `completeness = "incomplete"`.
- Returns `final_verdict = "UNVERIFIED_INCOMPLETE"` while preserving `url_model_prediction.label` (`"legitimate"`, `"uncertain"`, `"malicious"`) and `final_risk_score = 0`.

### 3. Dashboard UI (`dashboard/src/components/WebsiteInspector.tsx`)
- Recognizes `UNVERIFIED_INCOMPLETE` and renders it with an amber `#f59e0b` neutral badge and an explicit incomplete-inspection notice banner.
- Never renders `UNVERIFIED_INCOMPLETE` with the green `#10b981` `SAFE SIGNALS DETECTED` state.
- Dashboard TypeScript compilation and Vite bundling (`npm --prefix dashboard run build`) succeeded (`tsc && vite build`, `143 modules transformed`, `1.97s`).

## Contract Consistency Summary
| Layer | Incomplete / Failed Low-Score State | Preserved Risk Score | UI / Output Semantics |
|-------|-------------------------------------|----------------------|-----------------------|
| `inspect-website/index.ts` | `UNVERIFIED_INCOMPLETE` | `hybrid.finalScore` preserved | Never `SAFE SIGNALS DETECTED` |
| `ml/phase9/evidence_fusion.py` | `final_verdict = "UNVERIFIED_INCOMPLETE"` | `final_risk_score = 0` preserved | `url_model_prediction.label` preserved |
| `WebsiteInspector.tsx` | `UNVERIFIED_INCOMPLETE` | Displays returned score | Amber `#f59e0b` badge + notice banner; never green `#10b981` |
