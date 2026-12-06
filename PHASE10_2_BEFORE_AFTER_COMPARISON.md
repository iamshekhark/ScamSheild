# Phase 10.2 — Before / After Comparison

## Summary of Behavioral Changes (Phase 10.0 → Phase 10.1 / 10.2)

| Area | Before (Phase 10.0) | After (Phase 10.1 / 10.2 Verified Locally) |
|------|---------------------|--------------------------------------------|
| **Edge Function Incomplete Inspection** (`supabase/functions/inspect-website/index.ts`) | Low-score incomplete/failed inspections could receive a `SAFE` verdict. | `assessInspectionCompleteness` runs before assigning `verdict`; `completeness.state` in `{"incomplete", "failed"}` with `hybrid.finalScore <= 20` returns `UNVERIFIED_INCOMPLETE`. |
| **DNS Failure Handling** | Could fail open or be treated as benign low-risk. | Fail-closed DNS check + incomplete gating prevents `SAFE SIGNALS DETECTED`. |
| **Redirect Threat Intelligence** | Redirect destinations lacked dedicated `threat_intelligence` lookup. | Redirect destination checked against `threat_intelligence`. |
| **Evidence Fusion** (`ml/phase9/evidence_fusion.py`) | Incomplete non-PaaS URLs could be marked `SAFE` (`4/5` in controlled 22-case matrix). | `not dom_inspected` → `completeness = "incomplete"` applied consistently to PaaS and non-PaaS URLs; `incomplete_marked_safe` dropped from `4/5` to `0/5` (`TP=9, FP=0, TN=8, FN=0`). |
| **Dashboard Presentation** (`dashboard/src/components/WebsiteInspector.tsx`) | Could display green `SAFE` styling when backend returned low-score incomplete result. | `UNVERIFIED_INCOMPLETE` renders with amber `#f59e0b` badge and explicit notice banner; never green `#10b981`. |
| **Extension URL Scanning** (`extension/rules.js`) | `ScamEngine.scanUrl` operates independently on URLs. | Unchanged and unaffected by `evidence_fusion.py` DOM-completeness gating. |
